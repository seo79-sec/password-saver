package hello

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ABI definitions from userconsentverifierinterop.h, windows.security.credentials.ui.h
// and asyncinfo.h. All calls and releases stay on the same MTA thread.
var (
	combase      = windows.NewLazySystemDLL("combase.dll")
	initialize   = combase.NewProc("RoInitialize")
	uninitialize = combase.NewProc("RoUninitialize")
	getFactory   = combase.NewProc("RoGetActivationFactory")
	createString = combase.NewProc("WindowsCreateString")
	deleteString = combase.NewProc("WindowsDeleteString")
	statics      = windows.GUID{Data1: 0xaf4f3f91, Data2: 0x564c, Data3: 0x4ddc, Data4: [8]byte{0xb8, 0xb5, 0x97, 0x34, 0x47, 0x62, 0x7c, 0x65}}
	interop      = windows.GUID{Data1: 0x39e050c3, Data2: 0x4e74, Data3: 0x441a, Data4: [8]byte{0x8d, 0xc0, 0xb8, 0x11, 0x04, 0xdf, 0x94, 0x9c}}
	asyncResult  = windows.GUID{Data1: 0xfd596ffd, Data2: 0x2318, Data3: 0x558f, Data4: [8]byte{0x9d, 0xbe, 0xd2, 0x1d, 0xf4, 0x37, 0x64, 0xa5}}
	asyncInfo    = windows.GUID{Data1: 0x00000036, Data2: 0, Data3: 0, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
)

type unknownVtbl struct{ query, addRef, release uintptr }
type inspectableVtbl struct {
	unknownVtbl
	getIIDs, className, trustLevel uintptr
}
type factoryVtbl struct {
	inspectableVtbl
	request uintptr
}
type operationVtbl struct {
	inspectableVtbl
	putCompleted, getCompleted, getResults uintptr
}
type infoVtbl struct {
	inspectableVtbl
	id, status, errorCode, cancel, close uintptr
}

func hresult(hr uintptr) error {
	if int32(hr) < 0 {
		if uint32(hr) == 0x800704c7 || uint32(hr) == 0x80004004 {
			return resultError(6)
		}
		return fmt.Errorf("Ошибка Windows Hello (HRESULT 0x%08X)", uint32(hr))
	}
	return nil
}

func hstring(s string) (uintptr, error) {
	buf, err := windows.UTF16FromString(s)
	if err != nil {
		return 0, err
	}
	var handle uintptr
	hr, _, _ := createString.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)-1), uintptr(unsafe.Pointer(&handle)))
	return handle, hresult(hr)
}

func ownsWindow(hwnd windows.HWND) bool {
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err != nil || pid != uint32(os.Getpid()) {
		return false
	}
	var name [128]uint16
	n, err := windows.GetClassName(hwnd, &name[0], int32(len(name)))
	return err == nil && windows.UTF16ToString(name[:n]) == WindowClass
}

func Check(ctx context.Context) error { return consent(ctx, 0, "") }

func Verify(ctx context.Context, message string) error {
	hwnd, err := WindowHandle()
	if err != nil {
		return err
	}
	return consent(ctx, windows.HWND(hwnd), message)
}

func WindowHandle() (uintptr, error) {
	hwnd := windows.GetForegroundWindow()
	if !ownsWindow(hwnd) {
		return 0, errors.New("Переключитесь в окно PasswordSaver и повторите подтверждение")
	}
	return uintptr(hwnd), nil
}

func consent(ctx context.Context, hwnd windows.HWND, message string) error {
	if windows.RtlGetVersion().BuildNumber < 22000 {
		return errors.New("Для подтверждения в окне PasswordSaver нужна Windows 11 сборки 22000 или новее")
	}
	if err := ctx.Err(); err != nil {
		return resultError(6)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hr, _, _ := initialize.Call(1) // RO_INIT_MULTITHREADED
	if err := hresult(hr); err != nil {
		return err
	}
	defer uninitialize.Call()
	class, err := hstring("Windows.Security.Credentials.UI.UserConsentVerifier")
	if err != nil {
		return err
	}
	defer deleteString.Call(class)
	iid := &statics
	if hwnd != 0 {
		iid = &interop
	}
	var factory **factoryVtbl
	hr, _, _ = getFactory.Call(class, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&factory)))
	if err := hresult(hr); err != nil {
		return err
	}
	defer syscall.SyscallN((*factory).release, uintptr(unsafe.Pointer(factory)))
	var op **operationVtbl
	if hwnd == 0 {
		hr, _, _ = syscall.SyscallN((*factory).request, uintptr(unsafe.Pointer(factory)), uintptr(unsafe.Pointer(&op)))
	} else {
		label, err := hstring(message)
		if err != nil {
			return err
		}
		defer deleteString.Call(label)
		hr, _, _ = syscall.SyscallN((*factory).request, uintptr(unsafe.Pointer(factory)), uintptr(hwnd), label, uintptr(unsafe.Pointer(&asyncResult)), uintptr(unsafe.Pointer(&op)))
	}
	if err := hresult(hr); err != nil {
		return err
	}
	defer syscall.SyscallN((*op).release, uintptr(unsafe.Pointer(op)))
	return awaitConsent(ctx, hwnd, op)
}

func awaitConsent(ctx context.Context, hwnd windows.HWND, op **operationVtbl) error {
	var info **infoVtbl
	hr, _, _ := syscall.SyscallN((*op).query, uintptr(unsafe.Pointer(op)), uintptr(unsafe.Pointer(&asyncInfo)), uintptr(unsafe.Pointer(&info)))
	if err := hresult(hr); err != nil {
		return err
	}
	defer syscall.SyscallN((*info).release, uintptr(unsafe.Pointer(info)))
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if ctx.Err() != nil || (hwnd != 0 && !ownsWindow(hwnd)) {
			syscall.SyscallN((*info).cancel, uintptr(unsafe.Pointer(info)))
			return resultError(6)
		}
		var status uint32
		hr, _, _ = syscall.SyscallN((*info).status, uintptr(unsafe.Pointer(info)), uintptr(unsafe.Pointer(&status)))
		if err := hresult(hr); err != nil {
			return err
		}
		switch status {
		case 0: // Started
			select {
			case <-ctx.Done():
			case <-tick.C:
			}
		case 1, 3: // Completed or Error; GetResults returns the operation HRESULT.
			var result uint32
			hr, _, _ = syscall.SyscallN((*op).getResults, uintptr(unsafe.Pointer(op)), uintptr(unsafe.Pointer(&result)))
			if err := hresult(hr); err != nil {
				return err
			}
			if status != 1 {
				return errors.New("Windows не завершила проверку")
			}
			return resultError(result)
		case 2:
			return resultError(6)
		default:
			return errors.New("Неизвестное состояние проверки Windows Hello")
		}
	}
}
