package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"password-saver/internal/authrecovery"
	"password-saver/internal/hello"
)

func TestLoginV2WithAuthUnlocksWithoutPasswordAndPreservesSaves(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	ownerAuth := newFakeWebAuthnAuthenticator("owner-hello", 0x44)
	active := ownerAuth
	installFakeWebAuthn(t, &active)

	status, err := app.RegisterAuthRecovery(migrationTestPassword, "", "Windows Hello")
	if err != nil {
		t.Fatalf("RegisterAuthRecovery failed: %v", err)
	}
	if !status.Configured {
		t.Fatalf("expected auth recovery configured, got %+v", status)
	}

	app.Logout()
	if !app.IsLocked() {
		t.Fatal("expected vault to be locked after Logout")
	}

	needs2FA, err := app.LoginV2WithAuth()
	if err != nil {
		t.Fatalf("LoginV2WithAuth failed: %v", err)
	}
	if needs2FA {
		t.Fatal("expected needs2FA=false when 2FA is disabled")
	}
	if app.IsLocked() {
		t.Fatal("expected vault to be unlocked after LoginV2WithAuth")
	}

	accounts, err := app.GetAccounts()
	if err != nil || len(accounts) == 0 {
		t.Fatalf("GetAccounts after LoginV2WithAuth failed: accounts=%d err=%v", len(accounts), err)
	}

	// Saving an account on the Windows-Hello-unlocked session must preserve both
	// password unlock and Windows Hello unlock paths.
	if err := app.AddAccount("Hello-Saved-Record", "hello@example.test", "synthetic-record-password-95"); err != nil {
		t.Fatalf("AddAccount on Windows Hello session failed: %v", err)
	}
	app.Logout()

	// Re-open with master password and confirm record persisted.
	if needs2FA, err := app.LoginV2(migrationTestPassword); err != nil || needs2FA {
		t.Fatalf("LoginV2 after Hello save failed: needs2FA=%v err=%v", needs2FA, err)
	}
	afterPass, err := app.GetAccounts()
	if err != nil {
		t.Fatalf("GetAccounts after password login failed: %v", err)
	}
	found := false
	for _, a := range afterPass {
		if a.Title == "Hello-Saved-Record" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("account saved during Windows Hello session was not persisted")
	}
	app.Logout()

	// Re-open with Windows Hello again and confirm it still works.
	if needs2FA, err := app.LoginV2WithAuth(); err != nil || needs2FA {
		t.Fatalf("second LoginV2WithAuth failed: needs2FA=%v err=%v", needs2FA, err)
	}
	if app.IsLocked() {
		t.Fatal("expected vault unlocked after second LoginV2WithAuth")
	}
}

func TestLoginV2WithAuthNeverBypasses2FA(t *testing.T) {
	app, _, original := passwordChangeFixture(t, true)
	code := func() string { return currentCode(t, original.TwoFASecret) }

	ownerAuth := newFakeWebAuthnAuthenticator("owner-hello-2fa", 0x55)
	active := ownerAuth
	installFakeWebAuthn(t, &active)

	if _, err := app.RegisterAuthRecovery(migrationTestPassword, code(), "Windows Hello"); err != nil {
		t.Fatalf("RegisterAuthRecovery with 2FA failed: %v", err)
	}
	app.Logout()

	needs2FA, err := app.LoginV2WithAuth()
	if err != nil {
		t.Fatalf("LoginV2WithAuth with 2FA failed: %v", err)
	}
	if !needs2FA {
		t.Fatal("expected needs2FA=true when 2FA is enabled")
	}
	if !app.IsLocked() {
		t.Fatal("vault MUST remain locked until Verify2FA succeeds")
	}
	if _, err := app.GetAccounts(); err == nil {
		t.Fatal("GetAccounts MUST fail before Verify2FA completes")
	}

	if err := app.Verify2FA(code()); err != nil {
		t.Fatalf("Verify2FA after LoginV2WithAuth failed: %v", err)
	}
	if app.IsLocked() {
		t.Fatal("expected vault unlocked after Verify2FA")
	}
	if accounts, err := app.GetAccounts(); err != nil || len(accounts) == 0 {
		t.Fatalf("GetAccounts after Verify2FA failed: accounts=%d err=%v", len(accounts), err)
	}
}

func TestLoginV2WithAuthRejectsWrongPRFAndCancelledAndV3(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	ownerAuth := newFakeWebAuthnAuthenticator("owner-hello", 0x61)
	foreignAuth := newFakeWebAuthnAuthenticator("foreign-key", 0x77)
	active := ownerAuth
	installFakeWebAuthn(t, &active)

	if _, err := app.RegisterAuthRecovery(migrationTestPassword, "", "Windows Hello"); err != nil {
		t.Fatalf("RegisterAuthRecovery failed: %v", err)
	}
	app.Logout()

	// 1. User cancels Windows Hello dialog -> locked, error mapped cleanly.
	ownerAuth.assertErr = authrecovery.ErrUserCancelled
	if _, err := app.LoginV2WithAuth(); !errors.Is(err, errAuthRecoveryCancelled) {
		t.Fatalf("expected errAuthRecoveryCancelled, got %v", err)
	}
	if !app.IsLocked() {
		t.Fatal("vault must stay locked when Windows Hello prompt is cancelled")
	}
	ownerAuth.assertErr = nil

	// 2. Foreign authenticator returns wrong PRF -> rejected, locked.
	active = foreignAuth
	if _, err := app.LoginV2WithAuth(); !errors.Is(err, errAuthRecoveryInvalid) {
		t.Fatalf("expected errAuthRecoveryInvalid, got %v", err)
	}
	if !app.IsLocked() {
		t.Fatal("vault must stay locked for wrong PRF output")
	}
	active = ownerAuth

	// 3. v3 workspace on disk blocks Windows Hello login.
	dir, err := activeVaultStorageDirectory()
	if err != nil {
		t.Fatal(err)
	}
	v3Marker := filepath.Join(dir, "v3-workspace", "workspace.v2.enc")
	if err := os.MkdirAll(filepath.Dir(v3Marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v3Marker, []byte("stub"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.LoginV2WithAuth(); !errors.Is(err, errDeviceRekey) {
		t.Fatalf("expected errDeviceRekey when v3 workspace exists, got %v", err)
	}
	if !app.IsLocked() {
		t.Fatal("vault must stay locked when v3 workspace blocks auth login")
	}
}

func TestOSSecurityControlsClipboardAndSessionLock(t *testing.T) {
	origSupported := osSecSupported
	origSetScreen := osSecSetScreenCapture
	origCopy := osSecCopySecretToClipboard
	origClear := osSecClearClipboardIfMatch
	origMonitor := osSecStartSessionMonitor
	origEmit := osSecEmitLockedEvent
	t.Cleanup(func() {
		osSecSupported = origSupported
		osSecSetScreenCapture = origSetScreen
		osSecCopySecretToClipboard = origCopy
		osSecClearClipboardIfMatch = origClear
		osSecStartSessionMonitor = origMonitor
		osSecEmitLockedEvent = origEmit
	})

	var (
		mu              sync.Mutex
		screenCalls     []bool
		screenClass     string
		clipboardValue  string
		monitorCallback func(string)
		monitorStopped  bool
		emittedReasons  []string
	)

	osSecSupported = func() bool { return true }
	osSecSetScreenCapture = func(windowClass string, enabled bool) error {
		mu.Lock()
		defer mu.Unlock()
		screenClass = windowClass
		screenCalls = append(screenCalls, enabled)
		return nil
	}
	osSecCopySecretToClipboard = func(text string) error {
		mu.Lock()
		defer mu.Unlock()
		clipboardValue = text
		return nil
	}
	osSecClearClipboardIfMatch = func(expected string) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if clipboardValue == expected {
			clipboardValue = ""
			return true, nil
		}
		return false, nil
	}
	osSecStartSessionMonitor = func(onLock func(reason string)) func() {
		mu.Lock()
		monitorCallback = onLock
		mu.Unlock()
		return func() {
			mu.Lock()
			monitorStopped = true
			mu.Unlock()
		}
	}
	osSecEmitLockedEvent = func(ctx context.Context, reason string) {
		mu.Lock()
		emittedReasons = append(emittedReasons, reason)
		mu.Unlock()
	}

	app, _, _ := passwordChangeFixture(t, false)
	app.startup(context.Background())
	t.Cleanup(func() { app.shutdown() })

	status := app.GetOSSecurityStatus()
	if !status.Supported || !status.ScreenCaptureProtected || !status.LockOnOSLock || !status.SecureClipboardNative {
		t.Fatalf("unexpected initial OSSecurityStatus: %+v", status)
	}
	mu.Lock()
	if screenClass != hello.WindowClass || len(screenCalls) != 1 || !screenCalls[0] {
		t.Fatalf("startup did not apply screen protection: class=%q calls=%v", screenClass, screenCalls)
	}
	cb := monitorCallback
	mu.Unlock()
	if cb == nil {
		t.Fatal("startup did not register OS session lock monitor")
	}

	// Toggle screen protection OFF and back ON.
	status, err := app.SetScreenCaptureProtection(false)
	if err != nil || status.ScreenCaptureProtected {
		t.Fatalf("SetScreenCaptureProtection(false) failed: status=%+v err=%v", status, err)
	}
	status, err = app.SetScreenCaptureProtection(true)
	if err != nil || !status.ScreenCaptureProtected {
		t.Fatalf("SetScreenCaptureProtection(true) failed: status=%+v err=%v", status, err)
	}

	// Copy secret -> auto-clears after timeout if unchanged.
	if err := app.CopySecretToClipboard("secret-one", 1); err != nil {
		t.Fatalf("CopySecretToClipboard failed: %v", err)
	}
	// Copying a second secret supersedes the first timer.
	if err := app.CopySecretToClipboard("secret-two", 5); err != nil {
		t.Fatalf("second CopySecretToClipboard failed: %v", err)
	}
	time.Sleep(1150 * time.Millisecond)
	mu.Lock()
	stillTwo := clipboardValue == "secret-two"
	mu.Unlock()
	if !stillTwo {
		t.Fatal("stale timer cleared newer clipboard secret")
	}

	// Logout immediately clears tracked secret from clipboard.
	app.Logout()
	mu.Lock()
	clearedOnLogout := clipboardValue == ""
	mu.Unlock()
	if !clearedOnLogout {
		t.Fatal("Logout did not clear tracked secret from clipboard")
	}

	// Re-login and test OS session lock event when lockOnOSLock=false vs true.
	if _, err := app.LoginV2(migrationTestPassword); err != nil {
		t.Fatalf("re-login failed: %v", err)
	}
	if _, err := app.SetLockOnOSLock(false); err != nil {
		t.Fatalf("SetLockOnOSLock(false) failed: %v", err)
	}
	cb("session-lock")
	if app.IsLocked() {
		t.Fatal("OS lock must NOT lock vault when lockOnOSLock is disabled")
	}

	if _, err := app.SetLockOnOSLock(true); err != nil {
		t.Fatalf("SetLockOnOSLock(true) failed: %v", err)
	}
	if err := app.CopySecretToClipboard("secret-before-sleep", 60); err != nil {
		t.Fatalf("CopySecretToClipboard failed: %v", err)
	}
	cb("suspend")
	if !app.IsLocked() {
		t.Fatal("OS suspend MUST lock vault when lockOnOSLock is enabled")
	}
	mu.Lock()
	clearedOnSleep := clipboardValue == ""
	reasonsCopy := append([]string(nil), emittedReasons...)
	mu.Unlock()
	if !clearedOnSleep {
		t.Fatal("OS suspend lock did not clear tracked clipboard secret")
	}
	if len(reasonsCopy) != 1 || reasonsCopy[0] != "suspend" {
		t.Fatalf("unexpected emitted reasons: %v", reasonsCopy)
	}

	// shutdown() cleanly stops session monitor.
	app.shutdown()
	mu.Lock()
	stopped := monitorStopped
	mu.Unlock()
	if !stopped {
		t.Fatal("shutdown() did not stop OS session lock monitor")
	}
}
