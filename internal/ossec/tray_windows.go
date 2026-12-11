//go:build windows

package ossec

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmApp           = 0x8000
	wmTrayCallback  = wmApp + 1
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmContextMenu   = 0x007B

	nimAdd    = 0x00000000
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800

	tpmLeftAlign   = 0x0000
	tpmBottomAlign = 0x0020
	tpmNonotify    = 0x0080
	tpmReturnCmd   = 0x0100

	idiApplication = 32512
	trayIconUID    = 1

	imageIcon       = 1
	lrShared        = 0x00008000
	smCxSmIcon      = 49
	smCySmIcon      = 50
	wailsAppIconID  = 3
	legacyAppIconID = 1

	trayMenuOpen = 1001
	trayMenuLock = 1002
	trayMenuQuit = 1003
)

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type winPoint struct {
	X int32
	Y int32
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         winGUID
	hBalloonIcon     uintptr
}

type trayInstance struct {
	hwnd           uintptr
	hIcon          uintptr
	tooltip        string
	taskbarCreated uint32
	callbacks      TrayCallbacks
}

var (
	shell32                    = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIconW       = shell32.NewProc("Shell_NotifyIconW")
	procExtractIconExW         = shell32.NewProc("ExtractIconExW")
	procLoadIconW              = user32.NewProc("LoadIconW")
	procLoadImageW             = user32.NewProc("LoadImageW")
	procDestroyIcon            = user32.NewProc("DestroyIcon")
	procGetSystemMetrics       = user32.NewProc("GetSystemMetrics")
	procCreatePopupMenu        = user32.NewProc("CreatePopupMenu")
	procAppendMenuW            = user32.NewProc("AppendMenuW")
	procSetMenuDefaultItem     = user32.NewProc("SetMenuDefaultItem")
	procTrackPopupMenu         = user32.NewProc("TrackPopupMenu")
	procDestroyMenu            = user32.NewProc("DestroyMenu")
	procGetCursorPos           = user32.NewProc("GetCursorPos")
	procSetForegroundWindow    = user32.NewProc("SetForegroundWindow")
	procRegisterWindowMessageW = user32.NewProc("RegisterWindowMessageW")

	trayInstancesMu sync.RWMutex
	trayInstances   = map[uintptr]*trayInstance{}
	traySeq         atomic.Uint64
)

func loadAppTrayIcon(hInst uintptr) (hIcon uintptr, owned bool) {
	// 1. Extract the crisp small icon directly from our executable's embedded
	//    icon group regardless of whether Wails/winres assigned ID 3, ID 1, or a name.
	if exePath, err := os.Executable(); err == nil && exePath != "" {
		if pathPtr, pErr := windows.UTF16PtrFromString(exePath); pErr == nil {
			var smallIcon uintptr
			count, _, _ := procExtractIconExW.Call(
				uintptr(unsafe.Pointer(pathPtr)),
				0,
				0,
				uintptr(unsafe.Pointer(&smallIcon)),
				1,
			)
			if count > 0 && smallIcon != 0 {
				return smallIcon, true
			}
		}
	}

	// 2. Fallback to LoadImageW with exact system small-icon dimensions (handles DPI).
	cx, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	cy, _, _ := procGetSystemMetrics.Call(smCySmIcon)
	for _, resID := range []uintptr{wailsAppIconID, legacyAppIconID} {
		if h, _, _ := procLoadImageW.Call(hInst, resID, imageIcon, cx, cy, lrShared); h != 0 {
			return h, false
		}
		if h, _, _ := procLoadIconW.Call(hInst, resID); h != 0 {
			return h, false
		}
	}

	// 3. Final fallback (e.g. go test binaries without embedded .syso icon).
	h, _, _ := procLoadIconW.Call(0, idiApplication)
	return h, false
}

func addTrayIcon(inst *trayInstance) error {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = inst.hwnd
	nid.uID = trayIconUID
	nid.uFlags = nifMessage | nifIcon | nifTip
	nid.uCallbackMessage = wmTrayCallback
	nid.hIcon = inst.hIcon

	encoded := utf16.Encode([]rune(inst.tooltip))
	maxLen := len(nid.szTip) - 1
	if len(encoded) > maxLen {
		encoded = encoded[:maxLen]
	}
	copy(nid.szTip[:], encoded)

	r, _, err := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	if r == 0 {
		trayClass, _ := windows.UTF16PtrFromString("Shell_TrayWnd")
		trayWnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(trayClass)), 0)
		if trayWnd == 0 {
			return ErrTrayUnavailable
		}
		return fmt.Errorf("Shell_NotifyIconW(NIM_ADD) failed (cbSize=%d, hIcon=%#x, hwnd=%#x): %w", nid.cbSize, inst.hIcon, inst.hwnd, err)
	}
	return nil
}

func deleteTrayIcon(hwnd uintptr) {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = hwnd
	nid.uID = trayIconUID
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func appendTrayMenuItem(menu uintptr, flags uint32, id uintptr, label string) {
	if flags&mfSeparator != 0 {
		procAppendMenuW.Call(menu, uintptr(flags), 0, 0)
		return
	}
	ptr, err := windows.UTF16PtrFromString(label)
	if err != nil {
		return
	}
	procAppendMenuW.Call(menu, uintptr(flags), id, uintptr(unsafe.Pointer(ptr)))
}

func showTrayContextMenu(inst *trayInstance) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	appendTrayMenuItem(menu, mfString, trayMenuOpen, "Открыть PasswordSaver")
	appendTrayMenuItem(menu, mfString, trayMenuLock, "Заблокировать хранилище")
	appendTrayMenuItem(menu, mfSeparator, 0, "")
	appendTrayMenuItem(menu, mfString, trayMenuQuit, "Выход")
	procSetMenuDefaultItem.Call(menu, trayMenuOpen, 0)

	var pt winPoint
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(inst.hwnd)

	cmd, _, _ := procTrackPopupMenu.Call(
		menu,
		tpmLeftAlign|tpmBottomAlign|tpmNonotify|tpmReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		inst.hwnd,
		0,
	)
	// Required by MSDN to dismiss menu focus cleanly after TrackPopupMenu.
	procPostMessageW.Call(inst.hwnd, 0, 0, 0)

	switch cmd {
	case trayMenuOpen:
		if inst.callbacks.OnOpen != nil {
			go inst.callbacks.OnOpen()
		}
	case trayMenuLock:
		if inst.callbacks.OnLock != nil {
			go inst.callbacks.OnLock()
		}
	case trayMenuQuit:
		if inst.callbacks.OnQuit != nil {
			go inst.callbacks.OnQuit()
		}
	}
}

var trayWndProcCallback = syscall.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	trayInstancesMu.RLock()
	inst := trayInstances[hwnd]
	trayInstancesMu.RUnlock()

	if inst != nil && inst.taskbarCreated != 0 && msg == inst.taskbarCreated {
		_ = addTrayIcon(inst)
		return 0
	}

	switch msg {
	case wmTrayCallback:
		if inst == nil {
			return 0
		}
		event := uint32(lParam & 0xFFFF)
		switch event {
		case wmLButtonUp, wmLButtonDblClk:
			if inst.callbacks.OnOpen != nil {
				go inst.callbacks.OnOpen()
			}
		case wmRButtonUp, wmContextMenu:
			showTrayContextMenu(inst)
		}
		return 0
	case wmClose:
		deleteTrayIcon(hwnd)
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
})

// StartSystemTray registers a native Windows notification area icon with a
// right-click context menu (Open, Lock, Quit) on a dedicated OS thread.
// Calling the returned stop function removes the icon and exits the thread.
func StartSystemTray(tooltip string, cb TrayCallbacks) (func(), error) {
	if tooltip == "" {
		tooltip = "PasswordSaver"
	}
	type startResult struct {
		hwnd uintptr
		err  error
	}
	ready := make(chan startResult, 1)
	done := make(chan struct{})

	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hInst, _, _ := procGetModuleHandleW.Call(0)
		classNameStr := fmt.Sprintf("PasswordSaverTray_%d", traySeq.Add(1))
		className, err := windows.UTF16PtrFromString(classNameStr)
		if err != nil {
			ready <- startResult{err: err}
			return
		}
		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   trayWndProcCallback,
			hInstance:     hInst,
			lpszClassName: className,
		}
		atom, _, regErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		if atom == 0 {
			ready <- startResult{err: regErr}
			return
		}
		defer procUnregisterClassW.Call(uintptr(unsafe.Pointer(className)), hInst)

		hwnd, _, winErr := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(className)),
			0,
			0,
			0, 0, 0, 0,
			0,
			0,
			hInst,
			0,
		)
		if hwnd == 0 {
			ready <- startResult{err: winErr}
			return
		}

		// Load the embedded PasswordSaver small icon for the Windows notification area.
		hIcon, ownedIcon := loadAppTrayIcon(hInst)
		if ownedIcon {
			defer procDestroyIcon.Call(hIcon)
		}

		var taskbarCreated uint32
		if msgPtr, msgErr := windows.UTF16PtrFromString("TaskbarCreated"); msgErr == nil {
			r, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(msgPtr)))
			taskbarCreated = uint32(r)
		}

		inst := &trayInstance{
			hwnd:           hwnd,
			hIcon:          hIcon,
			tooltip:        tooltip,
			taskbarCreated: taskbarCreated,
			callbacks:      cb,
		}
		trayInstancesMu.Lock()
		trayInstances[hwnd] = inst
		trayInstancesMu.Unlock()
		defer func() {
			trayInstancesMu.Lock()
			delete(trayInstances, hwnd)
			trayInstancesMu.Unlock()
		}()

		if err := addTrayIcon(inst); err != nil {
			procDestroyWindow.Call(hwnd)
			ready <- startResult{err: err}
			return
		}
		defer deleteTrayIcon(hwnd)

		ready <- startResult{hwnd: hwnd}

		var m winMsg
		for {
			r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()

	res := <-ready
	if res.err != nil {
		<-done
		return nil, res.err
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			if res.hwnd != 0 {
				procPostMessageW.Call(res.hwnd, wmClose, 0, 0)
			}
			<-done
		})
	}, nil
}
