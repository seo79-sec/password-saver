//go:build windows

package ossec

import (
	"errors"
	"testing"
	"unsafe"
)

func readClipboardDWORDForTest(t *testing.T, format uint32) (uint32, bool) {
	t.Helper()
	owner, err := ensureClipboardOwnerHWND()
	if err != nil {
		t.Fatalf("ensureClipboardOwnerHWND: %v", err)
	}
	if err := openClipboardWithRetry(owner); err != nil {
		t.Fatalf("openClipboardWithRetry: %v", err)
	}
	defer procCloseClipboard.Call()
	hData, _, _ := procGetClipboardData.Call(uintptr(format))
	if hData == 0 {
		return 0, false
	}
	size, _, _ := procGlobalSize.Call(hData)
	if size < 4 {
		t.Fatalf("format 0x%x size=%d < 4", format, size)
	}
	ptr, _, _ := procGlobalLock.Call(hData)
	if ptr == 0 {
		t.Fatalf("GlobalLock failed for format 0x%x", format)
	}
	var raw [4]byte
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&raw[0])), ptr, 4)
	procGlobalUnlock.Call(hData)
	return uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24, true
}

func TestWindowsSecureClipboardAndClearIfUnchanged(t *testing.T) {
	const secret = "Synthetic-OSSEC-Secret-95!"
	if err := CopySecretToClipboard(secret); err != nil {
		t.Fatalf("CopySecretToClipboard: %v", err)
	}
	// Verify clipboard owner is our non-NULL message-only HWND.
	owner, _, _ := procGetClipboardOwner.Call()
	if owner == 0 || owner != clipboardOwnerHWND {
		t.Fatalf("expected non-NULL clipboard owner HWND %x, got %x", clipboardOwnerHWND, owner)
	}
	// Verify all three official privacy formats are present with exact DWORD values.
	if v, ok := readClipboardDWORDForTest(t, fmtExcludeFromMonitor); !ok || v != 1 {
		t.Fatalf("ExcludeClipboardContentFromMonitorProcessing = (%d, %v), want (1, true)", v, ok)
	}
	if v, ok := readClipboardDWORDForTest(t, fmtCanIncludeHistory); !ok || v != 0 {
		t.Fatalf("CanIncludeInClipboardHistory = (%d, %v), want (0, true)", v, ok)
	}
	if v, ok := readClipboardDWORDForTest(t, fmtCanUploadToCloud); !ok || v != 0 {
		t.Fatalf("CanUploadToCloudClipboard = (%d, %v), want (0, true)", v, ok)
	}
	// Different expected string must NOT clear the clipboard.
	cleared, err := ClearSecretFromClipboardIfUnchanged("other-value")
	if err != nil {
		t.Fatalf("ClearSecretFromClipboardIfUnchanged (mismatch): %v", err)
	}
	if cleared {
		t.Fatal("clipboard was cleared despite value mismatch")
	}
	// Matching expected string MUST clear the clipboard.
	cleared, err = ClearSecretFromClipboardIfUnchanged(secret)
	if err != nil {
		t.Fatalf("ClearSecretFromClipboardIfUnchanged (match): %v", err)
	}
	if !cleared {
		t.Fatal("clipboard was not cleared when expected value matched")
	}
	// Second clear is a safe no-op.
	cleared, err = ClearSecretFromClipboardIfUnchanged(secret)
	if err != nil || cleared {
		t.Fatalf("second clear expected (false, nil), got (%v, %v)", cleared, err)
	}
}

func TestWindowsSecureClipboardFailsClosedWhenPrivacyFormatFails(t *testing.T) {
	origSet := setClipboardDataFn
	origReg := registerClipboardFormatFn
	t.Cleanup(func() {
		setClipboardDataFn = origSet
		registerClipboardFormatFn = origReg
	})

	// Ensure formats are registered first.
	if err := CopySecretToClipboard("warm-up"); err != nil {
		t.Fatalf("warm-up CopySecretToClipboard: %v", err)
	}
	_, _ = ClearSecretFromClipboardIfUnchanged("warm-up")

	// Simulate failure while writing CanIncludeInClipboardHistory.
	injected := errors.New("injected history format failure")
	setClipboardDataFn = func(format uint32, hMem uintptr) error {
		if format == fmtCanIncludeHistory {
			return injected
		}
		return origSet(format, hMem)
	}
	const secret = "Must-Not-Leak-Unprotected!"
	err := CopySecretToClipboard(secret)
	if !errors.Is(err, injected) {
		t.Fatalf("expected injected privacy format error, got %v", err)
	}
	// Clipboard MUST have been emptied so the secret is never left unprotected.
	setClipboardDataFn = origSet
	cleared, clrErr := ClearSecretFromClipboardIfUnchanged(secret)
	if clrErr != nil {
		t.Fatalf("ClearSecretFromClipboardIfUnchanged: %v", clrErr)
	}
	if cleared {
		t.Fatal("secret remained in clipboard after privacy format failure")
	}
}

func TestWindowsSessionLockMonitorStartStopClean(t *testing.T) {
	stop := StartSessionLockMonitor(func(string) {})
	if stop == nil {
		t.Fatal("expected non-nil stop func")
	}
	stop()
	stop() // idempotent
}

func TestWindowsNotifyIconDataLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("x64 layout assertion")
	}
	var nid notifyIconDataW
	if got := unsafe.Sizeof(nid); got != 976 {
		t.Fatalf("sizeof(notifyIconDataW) = %d, want 976", got)
	}
	if unsafe.Offsetof(nid.hWnd) != 8 ||
		unsafe.Offsetof(nid.hIcon) != 32 ||
		unsafe.Offsetof(nid.szTip) != 40 ||
		unsafe.Offsetof(nid.dwState) != 296 ||
		unsafe.Offsetof(nid.guidItem) != 952 ||
		unsafe.Offsetof(nid.hBalloonIcon) != 968 {
		t.Fatalf("unexpected notifyIconDataW offsets: hWnd=%d hIcon=%d szTip=%d dwState=%d guidItem=%d hBalloonIcon=%d",
			unsafe.Offsetof(nid.hWnd), unsafe.Offsetof(nid.hIcon), unsafe.Offsetof(nid.szTip),
			unsafe.Offsetof(nid.dwState), unsafe.Offsetof(nid.guidItem), unsafe.Offsetof(nid.hBalloonIcon))
	}
}

func TestWindowsSystemTrayStartStopClean(t *testing.T) {
	stop, err := StartSystemTray("PasswordSaver Test", TrayCallbacks{
		OnOpen: func() {},
		OnLock: func() {},
		OnQuit: func() {},
	})
	if errors.Is(err, ErrTrayUnavailable) {
		t.Skip("Shell_TrayWnd absent in headless/CI session; verified graceful ErrTrayUnavailable")
	}
	if err != nil {
		t.Fatalf("StartSystemTray: %v", err)
	}
	if stop == nil {
		t.Fatal("expected non-nil tray stop func")
	}
	stop()
	stop() // idempotent
}
