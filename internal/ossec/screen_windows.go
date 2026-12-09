//go:build windows

package ossec

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wdaNone               = 0x00000000
	wdaMonitor            = 0x00000001
	wdaExcludeFromCapture = 0x00000011
)

var (
	user32                       = windows.NewLazySystemDLL("user32.dll")
	procFindWindowW              = user32.NewProc("FindWindowW")
	procSetWindowDisplayAffinity = user32.NewProc("SetWindowDisplayAffinity")
)

// Supported reports whether native Windows OS hardening APIs are available.
func Supported() bool { return true }

func findOwnedWindowByClass(windowClass string) (windows.HWND, error) {
	if windowClass == "" {
		return 0, ErrWindowNotFound
	}
	classPtr, err := windows.UTF16PtrFromString(windowClass)
	if err != nil {
		return 0, err
	}
	r, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(classPtr)), 0)
	if r == 0 {
		return 0, ErrWindowNotFound
	}
	hwnd := windows.HWND(r)
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err != nil || pid != uint32(os.Getpid()) {
		return 0, ErrWindowNotFound
	}
	return hwnd, nil
}

// SetScreenCaptureProtection enables or disables Windows display affinity
// protection (WDA_EXCLUDEFROMCAPTURE, with WDA_MONITOR fallback on older builds)
// strictly on the top-level window owned by this process.
func SetScreenCaptureProtection(windowClass string, enabled bool) error {
	hwnd, err := findOwnedWindowByClass(windowClass)
	if err != nil {
		return err
	}
	if !enabled {
		ok, _, callErr := procSetWindowDisplayAffinity.Call(uintptr(hwnd), wdaNone)
		if ok == 0 {
			return callErr
		}
		return nil
	}
	ok, _, _ := procSetWindowDisplayAffinity.Call(uintptr(hwnd), wdaExcludeFromCapture)
	if ok != 0 {
		return nil
	}
	// Fallback for Windows 10 builds earlier than 2004.
	ok, _, callErr := procSetWindowDisplayAffinity.Call(uintptr(hwnd), wdaMonitor)
	if ok == 0 {
		return callErr
	}
	return nil
}
