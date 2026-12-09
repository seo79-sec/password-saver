//go:build windows

package ossec

import (
	"testing"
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
