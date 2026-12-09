//go:build windows

package ossec

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmDestroy          = 0x0002
	wmClose            = 0x0010
	wmPowerBroadcast   = 0x0218
	wmWTSSessionChange = 0x02B1

	pbtAPMSuspend        = 0x0004
	wtsConsoleDisconnect = 0x2
	wtsRemoteDisconnect  = 0x4
	wtsSessionLock       = 0x7

	notifyForThisSession = 0
	hwndMessage          = ^uintptr(2) // HWND_MESSAGE = (HWND)-3
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

var (
	wtsapi32                        = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSRegisterSessionNotif     = wtsapi32.NewProc("WTSRegisterSessionNotification")
	procWTSUnRegisterSessionNotif   = wtsapi32.NewProc("WTSUnRegisterSessionNotification")
	procRegisterClassExW            = user32.NewProc("RegisterClassExW")
	procUnregisterClassW            = user32.NewProc("UnregisterClassW")
	procCreateWindowExW             = user32.NewProc("CreateWindowExW")
	procDestroyWindow               = user32.NewProc("DestroyWindow")
	procDefWindowProcW              = user32.NewProc("DefWindowProcW")
	procGetMessageW                 = user32.NewProc("GetMessageW")
	procPostMessageW                = user32.NewProc("PostMessageW")
	procPostQuitMessage             = user32.NewProc("PostQuitMessage")
	procDispatchMessageW            = user32.NewProc("DispatchMessageW")
	procGetModuleHandleW            = kernel32.NewProc("GetModuleHandleW")

	sessionCallbacksMu sync.RWMutex
	sessionCallbacks   = map[uintptr]func(string){}
	monitorSeq         atomic.Uint64
)

var sessionWndProcCallback = syscall.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmWTSSessionChange:
		switch wParam {
		case wtsSessionLock, wtsConsoleDisconnect, wtsRemoteDisconnect:
			invokeSessionLockCallback(hwnd, "Экран Windows заблокирован")
		}
		return 0
	case wmPowerBroadcast:
		if wParam == pbtAPMSuspend {
			invokeSessionLockCallback(hwnd, "Компьютер перешёл в спящий режим")
		}
		return 1
	case wmClose:
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
})

func invokeSessionLockCallback(hwnd uintptr, reason string) {
	sessionCallbacksMu.RLock()
	fn := sessionCallbacks[hwnd]
	sessionCallbacksMu.RUnlock()
	if fn != nil {
		go fn(reason)
	}
}

// StartSessionLockMonitor spawns a dedicated OS-locked thread with a hidden
// message-only window subscribed to Windows session lock and suspend events.
// Calling the returned stop function cleanly unsubscribes and exits the thread.
func StartSessionLockMonitor(onLock func(reason string)) func() {
	if onLock == nil {
		return func() {}
	}
	ready := make(chan uintptr, 1)
	done := make(chan struct{})

	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hInst, _, _ := procGetModuleHandleW.Call(0)
		classNameStr := fmt.Sprintf("PasswordSaverSessionWatch_%d", monitorSeq.Add(1))
		className, err := windows.UTF16PtrFromString(classNameStr)
		if err != nil {
			ready <- 0
			return
		}
		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   sessionWndProcCallback,
			hInstance:     hInst,
			lpszClassName: className,
		}
		atom, _, _ := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		if atom == 0 {
			ready <- 0
			return
		}
		defer procUnregisterClassW.Call(uintptr(unsafe.Pointer(className)), hInst)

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
		if hwnd == 0 {
			ready <- 0
			return
		}

		sessionCallbacksMu.Lock()
		sessionCallbacks[hwnd] = onLock
		sessionCallbacksMu.Unlock()
		defer func() {
			sessionCallbacksMu.Lock()
			delete(sessionCallbacks, hwnd)
			sessionCallbacksMu.Unlock()
		}()

		registered, _, _ := procWTSRegisterSessionNotif.Call(hwnd, notifyForThisSession)
		if registered != 0 {
			defer procWTSUnRegisterSessionNotif.Call(hwnd)
		}

		ready <- hwnd

		var m winMsg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()

	hwnd := <-ready
	var once sync.Once
	return func() {
		once.Do(func() {
			if hwnd != 0 {
				procPostMessageW.Call(hwnd, wmClose, 0, 0)
			}
			<-done
		})
	}
}
