package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func helloFixture(t *testing.T, useTOTP bool) (*App, *Vault) {
	t.Helper()
	app, _, vault := passwordChangeFixture(t, useTOTP)
	app.hello = helloPlatform{
		check:  func(context.Context) error { return nil },
		verify: func(context.Context, string) error { return nil },
		device: func() (string, error) { return "fixture-device", nil },
	}
	dir := filepath.Dir(app.v2Session.path)
	if _, err := writeMasterHintRecord(dir, "Лесное озеро"); err != nil {
		t.Fatal(err)
	}
	return app, vault
}

func runHello(t *testing.T, app *App, action, password, code string) string {
	t.Helper()
	id, err := app.BeginWindowsHello(action, password, code)
	if err != nil {
		t.Fatal(err)
	}
	if app.CommitWindowsHello(id) == nil {
		t.Fatal("commit before system verification")
	}
	if err := app.VerifyWindowsHello(id); err != nil {
		t.Fatal(err)
	}
	if err := app.CommitWindowsHello(id); err != nil {
		t.Fatal(err)
	}
	if app.CommitWindowsHello(id) == nil {
		t.Fatal("replayed commit")
	}
	return id
}

func TestWindowsHelloEnrollmentAndDeletion(t *testing.T) {
	app, vault := helloFixture(t, true)
	code := currentCode(t, vault.TwoFASecret)
	for _, credentials := range [][2]string{{"wrong", code}, {migrationTestPassword, ""}} {
		if _, err := app.BeginWindowsHello(helloEnable, credentials[0], credentials[1]); err == nil {
			t.Fatal("enrollment without fresh credentials")
		}
	}
	if _, err := app.BeginWindowsHello(helloDeleteHint, "", code); err == nil {
		t.Fatal("opt-in required")
	}
	runHello(t, app, helloEnable, migrationTestPassword, code)
	app.Logout()
	if needs, err := app.LoginV2(migrationTestPassword); err != nil || !needs {
		t.Fatal(needs, err)
	}
	if _, err := app.BeginWindowsHello(helloDeleteHint, "", code); err == nil {
		t.Fatal("partial login")
	}
	if err := app.Verify2FA(code); err != nil {
		t.Fatal(err)
	}
	if !app.GetWindowsHelloStatus().Enabled || app.devices != nil || app.phoneTransfer != nil {
		t.Fatal("unexpected session state")
	}
	if _, err := app.BeginWindowsHello(helloDeleteHint, "", ""); err == nil {
		t.Fatal("missing TOTP")
	}
	runHello(t, app, helloDeleteHint, "", code)
	if status, err := app.GetMasterPasswordHintStatus(); err != nil || status.Configured {
		t.Fatal(status, err)
	}
	if err := app.DisableWindowsHello(); err != nil || app.GetWindowsHelloStatus().Enabled {
		t.Fatal(err)
	}
}

func TestWindowsHelloRejectsLateSuccess(t *testing.T) {
	for _, event := range []string{"cancel", "logout-login", "idle", "profile", "changed hint", "disabled", "expired"} {
		t.Run(event, func(t *testing.T) {
			app, vault := helloFixture(t, false)
			runHello(t, app, helloEnable, migrationTestPassword, "")
			dir := filepath.Dir(app.v2Session.path)
			entered, release := make(chan struct{}), make(chan struct{})
			app.hello.verify = func(context.Context, string) error { close(entered); <-release; return nil }
			id, err := app.BeginWindowsHello(helloDeleteHint, "", "")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- app.VerifyWindowsHello(id) }()
			<-entered
			switch event {
			case "cancel":
				app.CancelWindowsHello(id)
			case "logout-login":
				app.Logout()
				loginForPasswordChange(t, app, migrationTestPassword, vault)
			case "idle":
				app.mu.Lock()
				app.lastActivity = time.Now().Add(-2 * app.idleTimeout)
				app.mu.Unlock()
			case "profile":
				restore := setStorageDirectoryOverrideForTest(t.TempDir())
				defer restore()
			case "changed hint":
				if _, err := writeMasterHintRecord(dir, "Лунная тропа"); err != nil {
					t.Fatal(err)
				}
			case "disabled":
				if err := app.DisableWindowsHello(); err != nil {
					t.Fatal(err)
				}
			case "expired":
				app.pendingHello.cancel()
			}
			close(release)
			<-done
			if app.CommitWindowsHello(id) == nil {
				t.Fatal("late success applied")
			}
			if _, present, err := readMasterHintRecord(dir); err != nil || !present {
				t.Fatal(present, err)
			}
		})
	}
}

func TestWindowsHelloSystemRefusalAndPasswordFallback(t *testing.T) {
	for _, reason := range []string{"Проверка Windows Hello отменена", "Windows Hello не настроен", "Политика Windows запрещает использование Windows Hello"} {
		t.Run(reason, func(t *testing.T) {
			app, _ := helloFixture(t, false)
			runHello(t, app, helloEnable, migrationTestPassword, "")
			refusal := errors.New(reason)
			app.hello.check = func(context.Context) error { return refusal }
			app.hello.verify = func(context.Context, string) error { return refusal }
			if status := app.GetWindowsHelloStatus(); status.Available || status.Message != reason {
				t.Fatal(status)
			}
			id, err := app.BeginWindowsHello(helloDeleteHint, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if err := app.VerifyWindowsHello(id); !errors.Is(err, refusal) {
				t.Fatal(err)
			}
			if app.CommitWindowsHello(id) == nil {
				t.Fatal("committed refused action")
			}
			if err := app.DeleteMasterPasswordHint(migrationTestPassword, ""); err != nil {
				t.Fatal(err)
			}
		})
	}
}
