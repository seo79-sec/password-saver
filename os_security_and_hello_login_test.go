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
	"password-saver/internal/ossec"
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

	// 3. Unconfigured / corrupt v3 workspace rejects Windows Hello login and stays locked.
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
	if _, err := app.LoginV2WithAuth(); !errors.Is(err, errAuthRecoveryUnavailable) {
		t.Fatalf("expected errAuthRecoveryUnavailable for unconfigured v3 workspace, got %v", err)
	}
	if !app.IsLocked() {
		t.Fatal("vault must stay locked when v3 workspace is missing matching auth slot")
	}
}

func TestRegisterAuthRecoveryDoesNotDeadlockOnStaleOrClosedSession(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	app.idleTimeout = 0

	// Corrupt the in-memory session digest to trigger the Phase 1 mismatch branch
	// that previously called a.logoutLocked() while holding session.mu.Lock().
	app.mu.Lock()
	app.v2Session.digest[0] ^= 0xff
	app.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		_, err := app.RegisterAuthRecovery(migrationTestPassword, "", "Windows Hello")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrVaultSessionChanged) {
			t.Fatalf("expected ErrVaultSessionChanged, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RegisterAuthRecovery deadlocked on stale session digest")
	}
	if !app.IsLocked() {
		t.Fatal("vault must be locked after stale session logout")
	}
}

func TestLoginV2WithAuthCancelledByLockDuringInteractivePrompt(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	app.idleTimeout = 0
	ownerAuth := newFakeWebAuthnAuthenticator("owner-hello", 0x55)
	active := ownerAuth
	installFakeWebAuthn(t, &active)

	if _, err := app.RegisterAuthRecovery(migrationTestPassword, "", "Windows Hello"); err != nil {
		t.Fatalf("RegisterAuthRecovery: %v", err)
	}
	app.Logout()

	enteredPrompt := make(chan struct{})
	releasePrompt := make(chan struct{})
	origAssert := authRecoveryAssert
	authRecoveryAssert = func(hwnd uintptr, rpID string, credID, prfSalt []byte) ([]byte, error) {
		close(enteredPrompt)
		<-releasePrompt
		return origAssert(hwnd, rpID, credID, prfSalt)
	}

	type loginResult struct {
		needs bool
		err   error
	}
	resCh := make(chan loginResult, 1)
	go func() {
		needs, err := app.LoginV2WithAuth()
		resCh <- loginResult{needs: needs, err: err}
	}()

	<-enteredPrompt
	// User or OS issues a Lock/Logout command while Windows Hello prompt is still open.
	app.Logout()
	close(releasePrompt)

	res := <-resCh
	if !errors.Is(res.err, errAuthRecoveryCancelled) {
		t.Fatalf("expected errAuthRecoveryCancelled when locked during Hello prompt, got needs=%v err=%v", res.needs, res.err)
	}
	if !app.IsLocked() {
		t.Fatal("stale in-flight LoginV2WithAuth must NOT unlock vault after Lock/Logout")
	}
}

func TestCopyAccountPasswordCancelledAndClearedOnConcurrentLogout(t *testing.T) {
	origCopy := osSecCopySecretToClipboard
	origClear := osSecClearClipboardIfMatch
	t.Cleanup(func() {
		osSecCopySecretToClipboard = origCopy
		osSecClearClipboardIfMatch = origClear
	})

	app, _, _ := passwordChangeFixture(t, false)
	app.idleTimeout = 0
	if err := app.AddAccount("RaceEntry|||Работа", "u@example.test", "Must-Never-Survive-Lock!99"); err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	accs, err := app.GetAccounts()
	if err != nil {
		t.Fatalf("GetAccounts: %v", err)
	}
	var targetID string
	for _, a := range accs {
		if a.Title == "RaceEntry|||Работа" {
			targetID = a.ID
		}
	}
	if targetID == "" {
		t.Fatal("target account not found")
	}

	var (
		clipMu        sync.Mutex
		clipboardText string
	)
	enteredCopy := make(chan struct{})
	releaseCopy := make(chan struct{})
	osSecCopySecretToClipboard = func(text string) error {
		close(enteredCopy)
		<-releaseCopy
		clipMu.Lock()
		clipboardText = text
		clipMu.Unlock()
		return nil
	}
	osSecClearClipboardIfMatch = func(expected string) (bool, error) {
		clipMu.Lock()
		defer clipMu.Unlock()
		if clipboardText == expected {
			clipboardText = ""
			return true, nil
		}
		return false, nil
	}

	copyDone := make(chan error, 1)
	go func() {
		copyDone <- app.CopyAccountPassword(targetID, 30)
	}()

	<-enteredCopy
	logoutDone := make(chan struct{})
	go func() {
		app.Logout()
		close(logoutDone)
	}()

	// Wait briefly so logoutLocked has incremented sessionLockSeq and is waiting on clipboardMu.
	time.Sleep(30 * time.Millisecond)
	close(releaseCopy)

	copyErr := <-copyDone
	<-logoutDone
	if copyErr == nil {
		t.Fatal("expected CopyAccountPassword to fail when vault locks during copy")
	}
	clipMu.Lock()
	leaked := clipboardText
	clipMu.Unlock()
	if leaked != "" {
		t.Fatalf("password remained in clipboard after concurrent Logout: %q", leaked)
	}
}

func TestLogoutClearsUnchangedCopiedSecretButPreservesNewerUserClipboard(t *testing.T) {
	origCopy := osSecCopySecretToClipboard
	origClear := osSecClearClipboardIfMatch
	t.Cleanup(func() {
		osSecCopySecretToClipboard = origCopy
		osSecClearClipboardIfMatch = origClear
	})

	app, _, _ := passwordChangeFixture(t, false)
	app.idleTimeout = 0
	if err := app.AddAccount("ClipEntry|||Общие", "u@example.test", "Secret-For-Clip!99"); err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	accs, err := app.GetAccounts()
	if err != nil {
		t.Fatalf("GetAccounts: %v", err)
	}
	var targetID string
	for _, a := range accs {
		if a.Title == "ClipEntry|||Общие" {
			targetID = a.ID
		}
	}

	var (
		clipMu        sync.Mutex
		clipboardText string
	)
	osSecCopySecretToClipboard = func(text string) error {
		clipMu.Lock()
		clipboardText = text
		clipMu.Unlock()
		return nil
	}
	osSecClearClipboardIfMatch = func(expected string) (bool, error) {
		clipMu.Lock()
		defer clipMu.Unlock()
		if clipboardText == expected {
			clipboardText = ""
			return true, nil
		}
		return false, nil
	}

	// 1. Copy password, then Logout while clipboard still holds the password -> cleared.
	if err := app.CopyAccountPassword(targetID, 30); err != nil {
		t.Fatalf("CopyAccountPassword 1: %v", err)
	}
	app.Logout()
	clipMu.Lock()
	afterUnchangedLogout := clipboardText
	clipMu.Unlock()
	if afterUnchangedLogout != "" {
		t.Fatalf("expected clipboard cleared on Logout, got %q", afterUnchangedLogout)
	}

	// 2. Re-login, copy password, user overwrites clipboard with newer text, then Logout -> newer text preserved!
	if _, err := app.LoginV2(migrationTestPassword); err != nil {
		t.Fatalf("LoginV2: %v", err)
	}
	if err := app.CopyAccountPassword(targetID, 30); err != nil {
		t.Fatalf("CopyAccountPassword 2: %v", err)
	}
	clipMu.Lock()
	clipboardText = "user-copied-newer-text"
	clipMu.Unlock()
	app.Logout()
	clipMu.Lock()
	afterOverwrittenLogout := clipboardText
	clipMu.Unlock()
	if afterOverwrittenLogout != "user-copied-newer-text" {
		t.Fatalf("Logout erased newer user clipboard value: got %q", afterOverwrittenLogout)
	}
}

func TestOSSecurityControlsClipboardAndSessionLock(t *testing.T) {
	origSupported := osSecSupported
	origSetScreen := osSecSetScreenCapture
	origCopy := osSecCopySecretToClipboard
	origClear := osSecClearClipboardIfMatch
	origMonitor := osSecStartSessionMonitor
	origTray := osSecStartSystemTray
	origEmit := osSecEmitLockedEvent
	t.Cleanup(func() {
		osSecSupported = origSupported
		osSecSetScreenCapture = origSetScreen
		osSecCopySecretToClipboard = origCopy
		osSecClearClipboardIfMatch = origClear
		osSecStartSessionMonitor = origMonitor
		osSecStartSystemTray = origTray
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
	osSecStartSystemTray = func(tooltip string, cb ossec.TrayCallbacks) (func(), error) {
		return func() {}, nil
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

func TestSystemTrayMinimizeToTrayAndLockOnMinimize(t *testing.T) {
	origSupported := osSecSupported
	origSetScreen := osSecSetScreenCapture
	origMonitor := osSecStartSessionMonitor
	origTray := osSecStartSystemTray
	origEmit := osSecEmitLockedEvent
	origShow := osSecWindowShow
	origHide := osSecWindowHide
	origMin := osSecWindowMinimise
	origQuit := osSecAppQuit
	t.Cleanup(func() {
		osSecSupported = origSupported
		osSecSetScreenCapture = origSetScreen
		osSecStartSessionMonitor = origMonitor
		osSecStartSystemTray = origTray
		osSecEmitLockedEvent = origEmit
		osSecWindowShow = origShow
		osSecWindowHide = origHide
		osSecWindowMinimise = origMin
		osSecAppQuit = origQuit
	})

	var (
		mu          sync.Mutex
		trayCB      ossec.TrayCallbacks
		trayStopped bool
		shown       int
		hidden      int
		minimised   int
		quitCalls   int
		reasons     []string
	)
	osSecSupported = func() bool { return true }
	osSecSetScreenCapture = func(string, bool) error { return nil }
	osSecStartSessionMonitor = func(func(string)) func() { return func() {} }
	osSecStartSystemTray = func(tooltip string, cb ossec.TrayCallbacks) (func(), error) {
		mu.Lock()
		trayCB = cb
		mu.Unlock()
		return func() {
			mu.Lock()
			trayStopped = true
			mu.Unlock()
		}, nil
	}
	osSecEmitLockedEvent = func(_ context.Context, reason string) {
		mu.Lock()
		reasons = append(reasons, reason)
		mu.Unlock()
	}
	osSecWindowShow = func(context.Context) { mu.Lock(); shown++; mu.Unlock() }
	osSecWindowHide = func(context.Context) { mu.Lock(); hidden++; mu.Unlock() }
	osSecWindowMinimise = func(context.Context) { mu.Lock(); minimised++; mu.Unlock() }
	osSecAppQuit = func(context.Context) { mu.Lock(); quitCalls++; mu.Unlock() }

	app, _, _ := passwordChangeFixture(t, false)
	app.startup(context.Background())
	t.Cleanup(func() { app.shutdown() })

	status := app.GetOSSecurityStatus()
	if !status.TrayAvailable || status.MinimizeToTray || status.LockOnMinimize {
		t.Fatalf("unexpected initial tray status: %+v", status)
	}

	// Default minimize does NOT lock and minimizes normally.
	app.HandleWindowMinimise()
	if app.IsLocked() {
		t.Fatal("default minimize must not lock vault")
	}
	mu.Lock()
	if minimised != 1 || hidden != 0 {
		t.Fatalf("expected normal minimize, got minimised=%d hidden=%d", minimised, hidden)
	}
	mu.Unlock()

	// Enable MinimizeToTray + LockOnMinimize.
	status, err := app.SetMinimizeToTray(true)
	if err != nil || !status.MinimizeToTray {
		t.Fatalf("SetMinimizeToTray(true) failed: status=%+v err=%v", status, err)
	}
	status, err = app.SetLockOnMinimize(true)
	if err != nil || !status.LockOnMinimize {
		t.Fatalf("SetLockOnMinimize(true) failed: status=%+v err=%v", status, err)
	}

	// HandleWindowMinimise now locks vault AND hides to tray.
	app.HandleWindowMinimise()
	if !app.IsLocked() {
		t.Fatal("HandleWindowMinimise MUST lock vault when LockOnMinimize is enabled")
	}
	mu.Lock()
	if hidden != 1 || len(reasons) != 1 || reasons[0] != "minimize" {
		t.Fatalf("expected hide+minimize lock, got hidden=%d reasons=%v", hidden, reasons)
	}
	mu.Unlock()

	// Re-login and test OnBeforeClose intercepting window close to hide in tray.
	if _, err := app.LoginV2(migrationTestPassword); err != nil {
		t.Fatalf("re-login failed: %v", err)
	}
	if prevent := app.handleBeforeClose(); !prevent {
		t.Fatal("handleBeforeClose must return true (hide to tray) when MinimizeToTray is enabled")
	}
	if !app.IsLocked() {
		t.Fatal("handleBeforeClose must lock vault when LockOnMinimize is enabled")
	}

	// Tray Open restores window; Tray Lock locks open vault with reason "tray".
	trayCB.OnOpen()
	if _, err := app.LoginV2(migrationTestPassword); err != nil {
		t.Fatalf("re-login 2 failed: %v", err)
	}
	trayCB.OnLock()
	if !app.IsLocked() {
		t.Fatal("tray OnLock must lock open vault")
	}

	// Tray Quit sets quitting=true, logs out, calls Quit, and lets handleBeforeClose exit.
	if _, err := app.LoginV2(migrationTestPassword); err != nil {
		t.Fatalf("re-login 3 failed: %v", err)
	}
	trayCB.OnQuit()
	if !app.IsLocked() {
		t.Fatal("tray OnQuit must lock vault")
	}
	if prevent := app.handleBeforeClose(); prevent {
		t.Fatal("handleBeforeClose must allow close after explicit QuitApp")
	}

	app.shutdown()
	mu.Lock()
	if !trayStopped || shown != 1 || quitCalls != 1 {
		t.Fatalf("unexpected tray lifecycle counts: stopped=%v shown=%d quit=%d", trayStopped, shown, quitCalls)
	}
	mu.Unlock()
}
