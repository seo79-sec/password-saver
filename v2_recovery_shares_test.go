package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	cryptov2 "password-saver/crypto/v2"
)

func createTestRecoveryShares(t *testing.T, app *App, code string) []string {
	t.Helper()
	shares, err := app.CreateRecoveryKeyShares(migrationTestPassword, code)
	if err != nil || len(shares) != 3 {
		t.Fatalf("issue shares: %v", err)
	}
	return shares
}

func TestRecoverySharesResetAllPairs(t *testing.T) {
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		t.Run(string(rune('A'+pair[0]))+string(rune('A'+pair[1])), func(t *testing.T) {
			app, engine, original := passwordChangeFixture(t, false)
			shares := createTestRecoveryShares(t, app, "")
			if err := app.VerifyRecoveryKeyShares(migrationTestPassword, "", shares[pair[0]], shares[pair[1]]); err != nil {
				t.Fatal(err)
			}
			app.Logout()
			before := importFileSnapshot(t, ".")
			prepare := func() string {
				t.Helper()
				token, err := app.PrepareRecoverySharesReset(shares[pair[0]], shares[pair[1]], "", rotatedTestPassword, rotatedTestPassword, false)
				if err != nil || token == "" {
					t.Fatalf("prepare: %v", err)
				}
				return token
			}
			token := prepare()
			app.CancelRecoveryKeyReset(token)
			expectImportSnapshot(t, ".", before)
			if err := app.ConfirmRecoveryKeyReset(token); !errors.Is(err, errRecoveryKeyExpired) {
				t.Fatalf("cancel: %v", err)
			}
			token = prepare()
			if err := app.ConfirmRecoveryKeyReset(token); err != nil {
				t.Fatal(err)
			}
			if _, err := app.PrepareRecoverySharesReset(shares[pair[0]], shares[pair[1]], "", rotatedTestPassword, rotatedTestPassword, false); !errors.Is(err, errRecoveryKeyUnavailable) {
				t.Fatalf("spent shares: %v", err)
			}
			reopened := passwordChangeApp(t, engine)
			if needed, err := reopened.LoginV2(rotatedTestPassword); needed || err != nil {
				t.Fatalf("new password: %v", err)
			}
			assertPasswordChangeVault(t, engine, dataFileV2, rotatedTestPassword, original)
			reopened.Logout()
		})
	}
}

func TestRecoverySharesFailureAndReplacement(t *testing.T) {
	app, engine, original := passwordChangeFixture(t, true)
	code := func() string { return currentCode(t, original.TwoFASecret) }
	old := createTestRecoveryShares(t, app, code())
	before := importFileSnapshot(t, ".")
	if shares, err := app.CreateRecoveryKeyShares(migrationTestPassword, ""); err == nil || shares != nil {
		t.Fatal("issue skipped TOTP")
	}
	failing, err := cryptov2.NewEngine(cryptov2.Options{Random: bytes.NewReader(make([]byte, 32))})
	if err != nil {
		t.Fatal(err)
	}
	app.v2Session.engine = failing
	if shares, err := app.CreateRecoveryKeyShares(migrationTestPassword, code()); !errors.Is(err, io.EOF) || shares != nil {
		t.Fatalf("failure during share preparation: %v", err)
	}
	expectImportSnapshot(t, ".", before)
	app.v2Session.engine = engine
	if err := app.VerifyRecoveryKeyShares(migrationTestPassword, code(), old[0], old[1]); err != nil {
		t.Fatal("failure revoked previous set")
	}
	replacement := createTestRecoveryShares(t, app, code())
	app.Logout()
	before = importFileSnapshot(t, ".")
	if _, err := app.PrepareRecoverySharesReset(old[0], old[1], code(), rotatedTestPassword, rotatedTestPassword, false); !errors.Is(err, errRecoveryKeyInvalid) {
		t.Fatalf("old set: %v", err)
	}
	if _, err := app.PrepareRecoverySharesReset(replacement[0], replacement[1], "", rotatedTestPassword, rotatedTestPassword, false); err == nil {
		t.Fatal("reset skipped TOTP")
	}
	expectImportSnapshot(t, ".", before)
	token, err := app.PrepareRecoverySharesReset(replacement[0], replacement[1], code(), rotatedTestPassword, rotatedTestPassword, false)
	if err != nil {
		t.Fatal(err)
	}
	app.CancelRecoveryKeyReset(token)
	expectImportSnapshot(t, ".", before)
	// The same shares remain usable after cancellation.
	token, err = app.PrepareRecoverySharesReset(replacement[0], replacement[1], code(), rotatedTestPassword, rotatedTestPassword, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.ConfirmRecoveryKeyReset(token); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverySharesBackupRules(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	shares := createTestRecoveryShares(t, app, "")
	app.Logout()
	before := importFileSnapshot(t, ".")
	if _, err := app.PrepareRecoverySharesReset(shares[0], shares[1], "", rotatedTestPassword, rotatedTestPassword, true); !errors.Is(err, errRecoveryKeyUsePrimary) {
		t.Fatalf("valid primary bypassed: %v", err)
	}
	expectImportSnapshot(t, ".", before)
	if err := os.WriteFile(dataFileV2, []byte("synthetic corrupt primary"), 0600); err != nil {
		t.Fatal(err)
	}
	token, err := app.PrepareRecoverySharesReset(shares[0], shares[2], "", rotatedTestPassword, rotatedTestPassword, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.ConfirmRecoveryKeyReset(token); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverySharesRetryAfterConcurrentFileChange(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	shares := createTestRecoveryShares(t, app, "")
	app.Logout()
	original := readPasswordChangeTestFile(t, dataFileV2+".bak")
	token, err := app.PrepareRecoverySharesReset(shares[0], shares[1], "", rotatedTestPassword, rotatedTestPassword, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataFileV2+".bak", append(bytes.Clone(original), ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if err := app.ConfirmRecoveryKeyReset(token); !errors.Is(err, ErrVaultSessionChanged) {
		t.Fatalf("concurrent replacement: %v", err)
	}
	if err := os.WriteFile(dataFileV2+".bak", original, 0600); err != nil {
		t.Fatal(err)
	}
	token, err = app.PrepareRecoverySharesReset(shares[0], shares[1], "", rotatedTestPassword, rotatedTestPassword, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.ConfirmRecoveryKeyReset(token); err != nil {
		t.Fatal(err)
	}
}
