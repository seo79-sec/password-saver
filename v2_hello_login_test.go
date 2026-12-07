package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"password-saver/internal/authrecovery"
)

func installHelloLoginFixture(t *testing.T, app *App, active **fakeWebAuthnAuthenticator) {
	t.Helper()
	installFakeWebAuthn(t, active)
	previousWindow, previousAssert := helloLoginWindow, helloLoginAssert
	t.Cleanup(func() { helloLoginWindow, helloLoginAssert = previousWindow, previousAssert })
	helloLoginWindow = func() (uintptr, error) { return 100, nil }
	helloLoginAssert = authRecoveryAssert
	register := authRecoveryRegister
	authRecoveryRegister = func(hwnd uintptr, rpID, displayName string, userID, salt []byte, attachment uint32) (*authrecovery.WebAuthnRegistration, error) {
		registration, err := register(hwnd, rpID, displayName, userID, salt, attachment)
		if err == nil && attachment == 1 && hwnd == 100 {
			registration.DeviceBound, registration.UsedTransport = true, 0x10
		}
		return registration, err
	}
	app.hello.device = func() (string, error) { return strings.Repeat("a", 64), nil }
}

func TestWindowsHelloLoginRequiresOptInAndTOTP(t *testing.T) {
	app, engine, vault := passwordChangeFixture(t, true)
	owner := newFakeWebAuthnAuthenticator("owner", 0x61)
	active := owner
	installHelloLoginFixture(t, app, &active)
	code := currentCode(t, vault.TwoFASecret)
	if _, err := app.RegisterAuthRecovery(migrationTestPassword, code, "Recovery only"); err != nil {
		t.Fatal(err)
	}
	app.Logout()
	if _, err := app.LoginV2WithWindowsHello(); !errors.Is(err, errHelloLoginUnavailable) {
		t.Fatal(err)
	}
	loginForPasswordChange(t, app, migrationTestPassword, vault)
	if _, err := app.RegisterWindowsHelloLogin("wrong", code, ""); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := app.RegisterWindowsHelloLogin(migrationTestPassword, "", ""); err == nil {
		t.Fatal("missing TOTP accepted")
	}
	if status, err := app.RegisterWindowsHelloLogin(migrationTestPassword, code, ""); err != nil || !status.WindowsHelloLogin {
		t.Fatal(status, err)
	}
	app.Logout()

	restarted := passwordChangeApp(t, engine)
	restarted.hello = app.hello
	active = newFakeWebAuthnAuthenticator("foreign", 0x62)
	if _, err := restarted.LoginV2WithWindowsHello(); err == nil || !restarted.IsLocked() {
		t.Fatal("foreign authenticator", err)
	}
	active = owner
	owner.assertErr = authrecovery.ErrUserCancelled
	if _, err := restarted.LoginV2WithWindowsHello(); !errors.Is(err, errAuthRecoveryCancelled) {
		t.Fatal(err)
	}
	owner.assertErr = nil
	if needs, err := restarted.LoginV2WithWindowsHello(); err != nil || !needs || !restarted.IsLocked() {
		t.Fatal(needs, err)
	}
	if _, err := restarted.GetAccounts(); err == nil {
		t.Fatal("accounts exposed before TOTP")
	}
	if err := restarted.Verify2FA(""); err == nil {
		t.Fatal("empty TOTP accepted")
	}
	if err := restarted.Verify2FA(code); err != nil || restarted.IsLocked() || restarted.devices != nil || restarted.phoneTransfer != nil {
		t.Fatal(err)
	}
	if err := restarted.AddAccount("After Hello", "fixture", "fixture"); err != nil {
		t.Fatal(err)
	}
	restarted.Logout()
	loginForPasswordChange(t, restarted, migrationTestPassword, vault)
}

func TestWindowsHelloLoginInvalidatedByLogout(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	active := newFakeWebAuthnAuthenticator("owner", 0x61)
	installHelloLoginFixture(t, app, &active)
	if _, err := app.RegisterWindowsHelloLogin(migrationTestPassword, "", ""); err != nil {
		t.Fatal(err)
	}
	app.Logout()
	started, release := make(chan struct{}), make(chan struct{})
	assert := helloLoginAssert
	helloLoginAssert = func(hwnd uintptr, rpID string, credentialID, salt []byte) ([]byte, error) {
		close(started)
		<-release
		return assert(hwnd, rpID, credentialID, salt)
	}
	done := make(chan error, 1)
	go func() { _, err := app.LoginV2WithWindowsHello(); done <- err }()
	<-started
	app.Logout()
	close(release)
	if err := <-done; !errors.Is(err, errHelloExpired) || !app.IsLocked() {
		t.Fatal(err)
	}
}

func TestWindowsHelloLoginNeedsOriginalWindowsProfile(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	active := newFakeWebAuthnAuthenticator("owner", 0x61)
	installHelloLoginFixture(t, app, &active)
	if _, err := app.RegisterWindowsHelloLogin(migrationTestPassword, "", ""); err != nil {
		t.Fatal(err)
	}
	app.Logout()
	app.hello.device = func() (string, error) { return strings.Repeat("b", 64), nil }
	app.hello.verify = func(context.Context, string) error { t.Fatal("consent path used to obtain key"); return nil }
	if _, err := app.LoginV2WithWindowsHello(); !errors.Is(err, errHelloLoginUnavailable) || !app.IsLocked() {
		t.Fatal(err)
	}
}
