//go:build windows

package ossec

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	kernel32                    = windows.NewLazySystemDLL("kernel32.dll")
	procOpenClipboard           = user32.NewProc("OpenClipboard")
	procCloseClipboard          = user32.NewProc("CloseClipboard")
	procEmptyClipboard          = user32.NewProc("EmptyClipboard")
	procSetClipboardData        = user32.NewProc("SetClipboardData")
	procGetClipboardData        = user32.NewProc("GetClipboardData")
	procGetClipboardOwner       = user32.NewProc("GetClipboardOwner")
	procRegisterClipboardFormat = user32.NewProc("RegisterClipboardFormatW")
	procGlobalAlloc             = kernel32.NewProc("GlobalAlloc")
	procGlobalFree              = kernel32.NewProc("GlobalFree")
	procGlobalLock              = kernel32.NewProc("GlobalLock")
	procGlobalUnlock            = kernel32.NewProc("GlobalUnlock")
	procGlobalSize              = kernel32.NewProc("GlobalSize")
	procRtlMoveMemory           = kernel32.NewProc("RtlMoveMemory")

	clipboardMu           sync.Mutex
	fmtExcludeFromMonitor uint32
	fmtCanIncludeHistory  uint32
	fmtCanUploadToCloud   uint32

	clipboardOwnerOnce sync.Once
	clipboardOwnerHWND uintptr
	clipboardOwnerSeq  atomic.Uint64

	// Test hooks; production code uses the real Win32 calls.
	registerClipboardFormatFn = defaultRegisterClipboardFormat
	setClipboardDataFn        = defaultSetClipboardData
)

var clipboardOwnerWndProc = syscall.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
})

func ensureClipboardOwnerHWND() (uintptr, error) {
	clipboardOwnerOnce.Do(func() {
		ready := make(chan uintptr, 1)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			hInst, _, _ := procGetModuleHandleW.Call(0)
			classNameStr := fmt.Sprintf("PasswordSaverClipboardOwner_%d", clipboardOwnerSeq.Add(1))
			className, err := windows.UTF16PtrFromString(classNameStr)
			if err != nil {
				ready <- 0
				return
			}
			wc := wndClassExW{
				cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
				lpfnWndProc:   clipboardOwnerWndProc,
				hInstance:     hInst,
				lpszClassName: className,
			}
			atom, _, _ := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
			if atom == 0 {
				ready <- 0
				return
			}
			hwnd, _, _ := procCreateWindowExW.Call(
				0,
				uintptr(unsafe.Pointer(className)),
				0,
				0,
				0, 0, 0, 0,
				hwndMessage,
				0,
				hInst,
				0,
			)
			ready <- hwnd
			if hwnd == 0 {
				return
			}
			var m winMsg
			for {
				r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
				if int32(r) <= 0 {
					break
				}
				procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
			}
		}()
		clipboardOwnerHWND = <-ready
	})
	if clipboardOwnerHWND == 0 {
		return 0, errors.New("не удалось создать служебное окно-владельца буфера обмена Windows")
	}
	return clipboardOwnerHWND, nil
}

func defaultRegisterClipboardFormat(name string) (uint32, error) {
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	r, _, callErr := procRegisterClipboardFormat.Call(uintptr(unsafe.Pointer(ptr)))
	if r == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return 0, fmt.Errorf("RegisterClipboardFormatW(%s): %w", name, callErr)
		}
		return 0, fmt.Errorf("RegisterClipboardFormatW(%s) returned 0", name)
	}
	return uint32(r), nil
}

func defaultSetClipboardData(format uint32, hMem uintptr) error {
	res, _, setErr := procSetClipboardData.Call(uintptr(format), hMem)
	if res == 0 {
		if setErr != nil && setErr != windows.ERROR_SUCCESS {
			return fmt.Errorf("SetClipboardData(0x%x): %w", format, setErr)
		}
		return fmt.Errorf("SetClipboardData(0x%x) failed", format)
	}
	return nil
}

func ensurePrivacyClipboardFormatsLocked() (excludeFmt, historyFmt, cloudFmt uint32, err error) {
	if fmtExcludeFromMonitor == 0 {
		fmtExcludeFromMonitor, err = registerClipboardFormatFn("ExcludeClipboardContentFromMonitorProcessing")
		if err != nil {
			return 0, 0, 0, fmt.Errorf("не удалось зарегистрировать защиту буфера обмена: %w", err)
		}
	}
	if fmtCanIncludeHistory == 0 {
		fmtCanIncludeHistory, err = registerClipboardFormatFn("CanIncludeInClipboardHistory")
		if err != nil {
			return 0, 0, 0, fmt.Errorf("не удалось зарегистрировать запрет истории буфера (Win+V): %w", err)
		}
	}
	if fmtCanUploadToCloud == 0 {
		fmtCanUploadToCloud, err = registerClipboardFormatFn("CanUploadToCloudClipboard")
		if err != nil {
			return 0, 0, 0, fmt.Errorf("не удалось зарегистрировать запрет облачной синхронизации буфера: %w", err)
		}
	}
	return fmtExcludeFromMonitor, fmtCanIncludeHistory, fmtCanUploadToCloud, nil
}

func openClipboardWithRetry(ownerHWND uintptr) error {
	for i := 0; i < 6; i++ {
		r, _, _ := procOpenClipboard.Call(ownerHWND)
		if r != 0 {
			return nil
		}
		time.Sleep(15 * time.Millisecond)
	}
	return errors.New("не удалось открыть буфер обмена Windows")
}

func setGlobalBytes(format uint32, data []byte) error {
	if format == 0 {
		return errors.New("недопустимый формат буфера обмена Windows (0)")
	}
	if len(data) == 0 {
		return errors.New("нельзя записать пустой блок данных в буфер обмена Windows")
	}
	hMem, _, callErr := procGlobalAlloc.Call(gmemMoveable, uintptr(len(data)))
	if hMem == 0 {
		return callErr
	}
	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return lockErr
	}
	procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)))
	runtime.KeepAlive(data)
	procGlobalUnlock.Call(hMem)

	if err := setClipboardDataFn(format, hMem); err != nil {
		procGlobalFree.Call(hMem)
		return err
	}
	return nil
}

// CopySecretToClipboard writes text to the Windows clipboard using an explicit
// message-only owner HWND and strictly verifies all Windows privacy formats so
// Clipboard History (Win+V), clipboard monitors, and Windows Cloud Clipboard do
// not persist the secret. If any privacy marker fails, the clipboard is emptied
// before closing and an error is returned.
func CopySecretToClipboard(text string) error {
	clipboardMu.Lock()
	defer clipboardMu.Unlock()

	ownerHWND, err := ensureClipboardOwnerHWND()
	if err != nil {
		return err
	}
	excludeFmt, historyFmt, cloudFmt, err := ensurePrivacyClipboardFormatsLocked()
	if err != nil {
		return err
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := openClipboardWithRetry(ownerHWND); err != nil {
		return err
	}
	defer procCloseClipboard.Call()

	if r, _, err := procEmptyClipboard.Call(); r == 0 {
		return err
	}

	encoded := utf16.Encode([]rune(text))
	encoded = append(encoded, 0)
	byteLen := len(encoded) * 2
	raw := make([]byte, byteLen)
	for i, u := range encoded {
		raw[i*2] = byte(u)
		raw[i*2+1] = byte(u >> 8)
	}
	defer clear(raw)
	defer clear(encoded)

	if err := setGlobalBytes(cfUnicodeText, raw); err != nil {
		procEmptyClipboard.Call()
		return err
	}
	// Require all official Windows privacy markers (standard DWORD values per
	// Microsoft Clipboard History / Cloud Clipboard documentation). If any
	// marker fails, empty the clipboard immediately so the secret is never left
	// exposed without protection.
	zeroDWORD := []byte{0, 0, 0, 0}
	oneDWORD := []byte{1, 0, 0, 0}
	if err := setGlobalBytes(excludeFmt, oneDWORD); err != nil {
		procEmptyClipboard.Call()
		return fmt.Errorf("не удалось установить защиту буфера от мониторов: %w", err)
	}
	if err := setGlobalBytes(historyFmt, zeroDWORD); err != nil {
		procEmptyClipboard.Call()
		return fmt.Errorf("не удалось запретить сохранение в историю буфера (Win+V): %w", err)
	}
	if err := setGlobalBytes(cloudFmt, zeroDWORD); err != nil {
		procEmptyClipboard.Call()
		return fmt.Errorf("не удалось запретить облачную синхронизацию буфера: %w", err)
	}
	return nil
}

// ClearSecretFromClipboardIfUnchanged empties the Windows clipboard ONLY if its
// current CF_UNICODETEXT content still matches expected.
func ClearSecretFromClipboardIfUnchanged(expected string) (bool, error) {
	clipboardMu.Lock()
	defer clipboardMu.Unlock()

	ownerHWND, err := ensureClipboardOwnerHWND()
	if err != nil {
		return false, err
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := openClipboardWithRetry(ownerHWND); err != nil {
		return false, err
	}
	defer procCloseClipboard.Call()

	hData, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if hData == 0 {
		return false, nil
	}
	size, _, _ := procGlobalSize.Call(hData)
	if size < 2 || size > 1<<20 {
		return false, nil
	}
	ptr, _, _ := procGlobalLock.Call(hData)
	if ptr == 0 {
		return false, nil
	}
	u16Len := int(size / 2)
	u16Slice := make([]uint16, u16Len)
	defer clear(u16Slice)
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&u16Slice[0])), ptr, uintptr(u16Len*2))
	procGlobalUnlock.Call(hData)
	end := 0
	for end < len(u16Slice) && u16Slice[end] != 0 {
		end++
	}
	current := string(utf16.Decode(u16Slice[:end]))

	if current != expected {
		return false, nil
	}
	if r, _, err := procEmptyClipboard.Call(); r == 0 {
		return false, err
	}
	return true, nil
}
