package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTwoFABackupCodesEnableVerifyConsumeAndRotate(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)

	setup, err := app.Generate2FA()
	if err != nil || setup.Secret == "" {
		t.Fatalf("Generate2FA: %v", err)
	}
	codes, err := app.ConfirmAndEnable2FAWithBackupCodes(setup.Secret, currentCode(t, setup.Secret))
	if err != nil {
		t.Fatalf("ConfirmAndEnable2FAWithBackupCodes: %v", err)
	}
	if len(codes) != twoFABackupCodeCount {
		t.Fatalf("expected %d backup codes, got %d", twoFABackupCodeCount, len(codes))
	}
	seen := make(map[string]struct{}, len(codes))
	for _, c := range codes {
		if len(c) != 9 || c[4] != '-' {
			t.Fatalf("unexpected backup code format: %q", c)
		}
		if _, dup := seen[c]; dup {
			t.Fatalf("duplicate backup code generated: %q", c)
		}
		seen[c] = struct{}{}
	}

	// Verify backup codes are stored only as salted hashes inside the encrypted vault.
	plaintext, err := engine.Decrypt(migrationTestPassword, readPasswordChangeTestFile(t, dataFileV2))
	if err != nil {
		t.Fatalf("decrypt vault: %v", err)
	}
	defer wipeBytes(plaintext)
	for _, c := range codes {
		bare := strings.ReplaceAll(c, "-", "")
		if bytes.Contains(plaintext, []byte(c)) || bytes.Contains(plaintext, []byte(bare)) {
			t.Fatalf("plaintext backup code %q leaked into vault JSON", c)
		}
	}

	status, err := app.GetTwoFABackupStatus()
	if err != nil {
		t.Fatalf("GetTwoFABackupStatus: %v", err)
	}
	if !status.Enabled || status.Total != twoFABackupCodeCount || status.Remaining != twoFABackupCodeCount {
		t.Fatalf("unexpected status: %+v", status)
	}

	// Log out and log in with a backup code using lowercase / no hyphen / Crockford lookalikes.
	app.Logout()
	if needs, err := app.LoginV2(migrationTestPassword); err != nil || !needs {
		t.Fatalf("LoginV2: needs=%v err=%v", needs, err)
	}
	lookalike := strings.ToLower(strings.ReplaceAll(codes[0], "-", ""))
	lookalike = strings.ReplaceAll(lookalike, "0", "o")
	lookalike = strings.ReplaceAll(lookalike, "1", "l")
	if err := app.Verify2FA(lookalike); err != nil {
		t.Fatalf("Verify2FA with normalized backup code %q (orig %q): %v", lookalike, codes[0], err)
	}
	if app.IsLocked() {
		t.Fatal("vault still locked after backup code Verify2FA")
	}

	status, err = app.GetTwoFABackupStatus()
	if err != nil {
		t.Fatalf("GetTwoFABackupStatus after consume: %v", err)
	}
	if status.Remaining != twoFABackupCodeCount-1 {
		t.Fatalf("expected %d remaining, got %d", twoFABackupCodeCount-1, status.Remaining)
	}

	// Reopen from disk and confirm the consumed code cannot be reused.
	reopened := passwordChangeApp(t, engine)
	if needs, err := reopened.LoginV2(migrationTestPassword); err != nil || !needs {
		t.Fatalf("reopened LoginV2: needs=%v err=%v", needs, err)
	}
	if err := reopened.Verify2FA(codes[0]); err == nil {
		t.Fatal("reused backup code was accepted")
	}
	// A fresh unused code works.
	if err := reopened.Verify2FA(codes[1]); err != nil {
		t.Fatalf("second backup code rejected: %v", err)
	}

	// Regenerating codes requires live 6-digit TOTP (not a backup code).
	if _, err := reopened.GenerateTwoFABackupCodes(migrationTestPassword, codes[2]); err == nil {
		t.Fatal("GenerateTwoFABackupCodes accepted a backup code instead of live TOTP")
	}
	if _, err := reopened.GenerateTwoFABackupCodes("wrong-password", currentCode(t, setup.Secret)); err == nil {
		t.Fatal("GenerateTwoFABackupCodes accepted wrong password")
	}
	rotated, err := reopened.GenerateTwoFABackupCodes(migrationTestPassword, currentCode(t, setup.Secret))
	if err != nil {
		t.Fatalf("GenerateTwoFABackupCodes: %v", err)
	}
	if len(rotated) != twoFABackupCodeCount {
		t.Fatalf("expected %d rotated codes, got %d", twoFABackupCodeCount, len(rotated))
	}
	status, err = reopened.GetTwoFABackupStatus()
	if err != nil || status.Remaining != twoFABackupCodeCount {
		t.Fatalf("status after rotation: %+v err=%v", status, err)
	}

	// Old unused codes are invalidated by rotation; new codes work.
	reopened.Logout()
	if needs, err := reopened.LoginV2(migrationTestPassword); err != nil || !needs {
		t.Fatalf("reopened LoginV2 after rotation: needs=%v err=%v", needs, err)
	}
	if err := reopened.Verify2FA(codes[2]); err == nil {
		t.Fatal("old backup code accepted after rotation")
	}
	if err := reopened.Verify2FA(rotated[0]); err != nil {
		t.Fatalf("new rotated backup code rejected: %v", err)
	}
}

func TestRecoveryPasswordResetAcceptsAndBurnsTwoFABackupCode(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)
	setup, err := app.Generate2FA()
	if err != nil {
		t.Fatalf("Generate2FA: %v", err)
	}
	codes, err := app.ConfirmAndEnable2FAWithBackupCodes(setup.Secret, currentCode(t, setup.Secret))
	if err != nil {
		t.Fatalf("ConfirmAndEnable2FAWithBackupCodes: %v", err)
	}
	key := createTestRecoveryKey(t, app, currentCode(t, setup.Secret))
	app.Logout()

	// Reset password using Recovery Key + 2FA backup code (no live TOTP phone).
	token, err := app.PrepareRecoveryKeyReset(key, codes[0], rotatedTestPassword, rotatedTestPassword, false)
	if err != nil || token == "" {
		t.Fatalf("PrepareRecoveryKeyReset with backup code: %v", err)
	}
	if err := app.ConfirmRecoveryKeyReset(token); err != nil {
		t.Fatalf("ConfirmRecoveryKeyReset: %v", err)
	}

	// Log in with new password: consumed backup code must be rejected, another works.
	reopened := passwordChangeApp(t, engine)
	if needs, err := reopened.LoginV2(rotatedTestPassword); err != nil || !needs {
		t.Fatalf("LoginV2 after reset: needs=%v err=%v", needs, err)
	}
	if err := reopened.Verify2FA(codes[0]); err == nil {
		t.Fatal("backup code used during password reset was not burned")
	}
	if err := reopened.Verify2FA(codes[1]); err != nil {
		t.Fatalf("remaining backup code failed after password reset: %v", err)
	}
	status, err := reopened.GetTwoFABackupStatus()
	if err != nil || status.Remaining != twoFABackupCodeCount-2 {
		t.Fatalf("expected %d remaining after reset+login, got %+v err=%v", twoFABackupCodeCount-2, status, err)
	}
}

func TestTwoFAResetByKeyAndSharesRequiresBothFactorsAndPreservesSlots(t *testing.T) {
	app, engine, original := passwordChangeFixture(t, true)
	totpCode := func() string { return currentCode(t, original.TwoFASecret) }

	// Enroll 2-of-3 Shamir shares (which also produces a recovery slot).
	shares, err := app.CreateRecoveryKeyShares(migrationTestPassword, totpCode())
	if err != nil || len(shares) != 3 {
		t.Fatalf("CreateRecoveryKeyShares: %v", err)
	}
	// Also enroll WebAuthn PRF authenticator to verify BOTH slots survive TOTP reset.
	fake := newFakeWebAuthnAuthenticator("Synthetic Hello", 0x42)
	active := fake
	installFakeWebAuthn(t, &active)
	if _, err := app.RegisterAuthRecovery(migrationTestPassword, totpCode(), "Work Laptop"); err != nil {
		t.Fatalf("RegisterAuthRecovery: %v", err)
	}

	// Must fail while unlocked.
	if _, err := app.PrepareTwoFAResetByShares(migrationTestPassword, shares[0], shares[1]); !errors.Is(err, errTwoFAResetLockedOnly) {
		t.Fatalf("expected locked-only error while unlocked, got %v", err)
	}
	app.Logout()

	// Must fail if only master password is right (wrong recovery key).
	if _, err := app.PrepareTwoFAResetByKey(migrationTestPassword, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH"); !errors.Is(err, errRecoveryKeyInvalid) {
		t.Fatalf("wrong recovery key: %v", err)
	}
	// Must fail if only shares are right (wrong master password).
	if _, err := app.PrepareTwoFAResetByShares("wrong master password", shares[0], shares[1]); !errors.Is(err, ErrVaultV2Authentication) {
		t.Fatalf("wrong master password: %v", err)
	}

	before := importFileSnapshot(t, ".")
	// Prepare + cancel leaves files untouched.
	cancelTok, err := app.PrepareTwoFAResetByShares(migrationTestPassword, shares[0], shares[2])
	if err != nil || cancelTok == "" {
		t.Fatalf("PrepareTwoFAResetByShares (cancel): %v", err)
	}
	app.CancelTwoFAReset(cancelTok)
	if err := app.ConfirmTwoFAReset(cancelTok); !errors.Is(err, errTwoFAResetExpired) {
		t.Fatalf("expected expired error after cancel, got %v", err)
	}
	expectImportSnapshot(t, ".", before)

	// Prepare + expire fails safely.
	expTok, err := app.PrepareTwoFAResetByShares(migrationTestPassword, shares[0], shares[1])
	if err != nil {
		t.Fatalf("PrepareTwoFAResetByShares (expire): %v", err)
	}
	app.mu.Lock()
	app.pendingTwoFAReset.expires = time.Now().Add(-time.Second)
	app.mu.Unlock()
	if err := app.ConfirmTwoFAReset(expTok); !errors.Is(err, errTwoFAResetExpired) {
		t.Fatalf("expected expired error, got %v", err)
	}
	expectImportSnapshot(t, ".", before)

	// Prepare + confirm succeeds, disables 2FA, preserves accounts and BOTH recovery slots.
	token, err := app.PrepareTwoFAResetByShares(migrationTestPassword, shares[1], shares[2])
	if err != nil || token == "" {
		t.Fatalf("PrepareTwoFAResetByShares: %v", err)
	}
	if err := app.ConfirmTwoFAReset(token); err != nil {
		t.Fatalf("ConfirmTwoFAReset: %v", err)
	}

	// Verify vault opens with master password alone (no TOTP) and data is intact.
	reopened := passwordChangeApp(t, engine)
	needs2FA, err := reopened.LoginV2(migrationTestPassword)
	if err != nil {
		t.Fatalf("LoginV2 after 2FA reset: %v", err)
	}
	if needs2FA {
		t.Fatal("2FA still required after ConfirmTwoFAReset")
	}
	if reopened.IsLocked() {
		t.Fatal("vault still locked after LoginV2 with 2FA disabled")
	}
	if len(reopened.vault.Accounts) != len(original.Accounts) {
		t.Fatalf("accounts count mismatch: got %d want %d", len(reopened.vault.Accounts), len(original.Accounts))
	}
	// Verify BOTH recovery slots were preserved across TOTP reset.
	if err := reopened.VerifyRecoveryKeyShares(migrationTestPassword, "", shares[0], shares[1]); err != nil {
		t.Fatalf("recovery key / Shamir slot was lost during 2FA reset: %v", err)
	}
	if !reopened.GetAuthRecoveryStatus().Configured {
		t.Fatal("WebAuthn PRF slot was lost during 2FA reset")
	}
	// Verify disk JSON has no residual TwoFASecret or backup codes.
	plainAfter, err := engine.Decrypt(migrationTestPassword, readPasswordChangeTestFile(t, dataFileV2))
	if err != nil {
		t.Fatalf("decrypt after 2FA reset: %v", err)
	}
	defer wipeBytes(plainAfter)
	var v Vault
	if err := json.Unmarshal(plainAfter, &v); err != nil {
		t.Fatalf("unmarshal after 2FA reset: %v", err)
	}
	if v.TwoFAEnabled || v.TwoFASecret != "" || len(v.TwoFABackupCodes) != 0 {
		t.Fatalf("residual 2FA data left in vault: enabled=%v secret=%q codes=%d", v.TwoFAEnabled, v.TwoFASecret, len(v.TwoFABackupCodes))
	}
}

func TestTwoFAResetByAuthRequiresBothFactorsAndRejectsWhenDisabled(t *testing.T) {
	app, engine, original := passwordChangeFixture(t, true)
	totpCode := func() string { return currentCode(t, original.TwoFASecret) }

	fake := newFakeWebAuthnAuthenticator("Synthetic Security Key", 0x77)
	active := fake
	installFakeWebAuthn(t, &active)

	if _, err := app.RegisterAuthRecovery(migrationTestPassword, totpCode(), "YubiKey"); err != nil {
		t.Fatalf("RegisterAuthRecovery: %v", err)
	}
	app.Logout()

	// Wrong master password must fail before/without staging.
	if _, err := app.PrepareTwoFAResetByAuth("wrong-master-password"); !errors.Is(err, ErrVaultV2Authentication) {
		t.Fatalf("wrong master password for auth 2FA reset: %v", err)
	}

	// Wrong authenticator PRF output must fail.
	wrongFake := newFakeWebAuthnAuthenticator("Wrong Key", 0x99)
	wrongFake.credID = fake.credID
	active = wrongFake
	if _, err := app.PrepareTwoFAResetByAuth(migrationTestPassword); !errors.Is(err, errAuthRecoveryInvalid) {
		t.Fatalf("wrong authenticator for 2FA reset: %v", err)
	}

	// Correct password + correct authenticator succeeds.
	active = fake
	token, err := app.PrepareTwoFAResetByAuth(migrationTestPassword)
	if err != nil || token == "" {
		t.Fatalf("PrepareTwoFAResetByAuth: %v", err)
	}
	if err := app.ConfirmTwoFAReset(token); err != nil {
		t.Fatalf("ConfirmTwoFAReset (auth): %v", err)
	}

	// Second reset attempt when 2FA is already disabled must fail cleanly.
	if _, err := app.PrepareTwoFAResetByAuth(migrationTestPassword); !errors.Is(err, errTwoFANotEnabled) {
		t.Fatalf("expected errTwoFANotEnabled, got %v", err)
	}

	// Reopen and confirm login works without 2FA and auth recovery slot is still active.
	reopened := passwordChangeApp(t, engine)
	if needs, err := reopened.LoginV2(migrationTestPassword); err != nil || needs {
		t.Fatalf("LoginV2 after auth 2FA reset: needs=%v err=%v", needs, err)
	}
	if !reopened.GetAuthRecoveryStatus().Configured {
		t.Fatal("auth recovery slot lost after auth 2FA reset")
	}
}

func TestTwoFAResetBlockedInV3Workspace(t *testing.T) {
	app, _, original := passwordChangeFixture(t, true)
	key := createTestRecoveryKey(t, app, currentCode(t, original.TwoFASecret))
	app.Logout()

	dir, err := activeVaultStorageDirectory()
	if err != nil {
		t.Fatalf("activeVaultStorageDirectory: %v", err)
	}
	wsDir := filepath.Join(dir, "v3-workspace")
	if err := os.MkdirAll(wsDir, 0700); err != nil {
		t.Fatalf("mkdir v3-workspace: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "workspace.v2.enc"), []byte("synthetic-v3"), 0600); err != nil {
		t.Fatalf("write stub workspace.v2.enc: %v", err)
	}

	if _, err := app.PrepareTwoFAResetByKey(migrationTestPassword, key); !errors.Is(err, errDeviceRekey) {
		t.Fatalf("expected errDeviceRekey when v3 workspace exists, got %v", err)
	}
}

func TestAuthRecoveryPasswordResetAcceptsAndBurnsTwoFABackupCode(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)
	setup, err := app.Generate2FA()
	if err != nil {
		t.Fatalf("Generate2FA: %v", err)
	}
	codes, err := app.ConfirmAndEnable2FAWithBackupCodes(setup.Secret, currentCode(t, setup.Secret))
	if err != nil {
		t.Fatalf("ConfirmAndEnable2FAWithBackupCodes: %v", err)
	}
	fake := newFakeWebAuthnAuthenticator("Synthetic Auth Backup", 0x55)
	active := fake
	installFakeWebAuthn(t, &active)
	if _, err := app.RegisterAuthRecovery(migrationTestPassword, currentCode(t, setup.Secret), "Laptop"); err != nil {
		t.Fatalf("RegisterAuthRecovery: %v", err)
	}
	app.Logout()

	token, err := app.PrepareAuthRecoveryReset(codes[0], rotatedTestPassword, rotatedTestPassword, false)
	if err != nil || token == "" {
		t.Fatalf("PrepareAuthRecoveryReset with backup code: %v", err)
	}
	if err := app.ConfirmRecoveryKeyReset(token); err != nil {
		t.Fatalf("ConfirmRecoveryKeyReset: %v", err)
	}

	reopened := passwordChangeApp(t, engine)
	if needs, err := reopened.LoginV2(rotatedTestPassword); err != nil || !needs {
		t.Fatalf("LoginV2 after auth reset: needs=%v err=%v", needs, err)
	}
	if err := reopened.Verify2FA(codes[0]); err == nil {
		t.Fatal("backup code used in PrepareAuthRecoveryReset was not burned")
	}
	if err := reopened.Verify2FA(codes[1]); err != nil {
		t.Fatalf("second backup code rejected after auth reset: %v", err)
	}
}
