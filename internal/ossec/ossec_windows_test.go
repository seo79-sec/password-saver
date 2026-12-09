//go:build windows

package ossec

import (
	"errors"
	"testing"
	"unsafe"
)

func TestWindowsSecureClipboardAndClearIfUnchanged(t *testing.T) {
	const secret = "Synthetic-OSSEC-Secret-95!"
	if err := CopySecretToClipboard(secret); err != nil {
		t.Fatalf("CopySecretToClipboard: %v", err)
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
