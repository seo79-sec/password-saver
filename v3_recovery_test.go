package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestV3RecoveryPaperKeyFullLifecycleAndSQLiteSurvival(t *testing.T) {
	owner, engine, _ := passwordChangeFixture(t, false)
	owner.idleTimeout = 0

	// Enable 2FA with 8 backup codes BEFORE converting to v3 workspace.
	setup, err := owner.Generate2FA()
	if err != nil {
		t.Fatalf("Generate2FA: %v", err)
	}
	totpCode := func() string { return currentCode(t, setup.Secret) }
	backupCodes, err := owner.ConfirmAndEnable2FAWithBackupCodes(setup.Secret, totpCode())
	if err != nil {
		t.Fatalf("ConfirmAndEnable2FAWithBackupCodes: %v", err)
	}

	// Add a sentinel record that gets migrated into the encrypted v3 SQLite replica.
	if err := owner.AddAccount("v3-before-recovery-enroll|||Work", "alice@example.test", "SynthPass!1"); err != nil {
		t.Fatalf("AddAccount before v3 prepare: %v", err)
	}

	// Activate real v3 owner workspace with encrypted workspace.v2.enc and SQLite replica.
	deviceTestPrepare(t, owner, totpCode())

	// Readiness initially reports v3 active with no v3 recovery configured -> low.
	readiness, err := owner.GetRecoveryReadiness()
	if err != nil {
		t.Fatalf("GetRecoveryReadiness (before): %v", err)
	}
	if !readiness.V3Blocked || readiness.V3RecoveryConfigured || readiness.Level != "low" {
		t.Fatalf("expected low v3 readiness before enroll, got %+v", readiness)
	}

	// Enroll v3 Paper Key + QR across vault.v2.enc and workspace.v2.enc.
	kit, err := owner.CreateV3RecoveryPaperKeyKit(migrationTestPassword, totpCode())
	if err != nil {
		t.Fatalf("CreateV3RecoveryPaperKeyKit: %v", err)
	}
	if !strings.HasPrefix(kit.Key, "PSRK1-") || !strings.HasPrefix(kit.QRCode, "data:image/png;base64,") {
		t.Fatalf("unexpected v3 PaperKeyKit: key=%q qrLen=%d", kit.Key, len(kit.QRCode))
	}

	// Readiness upgrades to high and dry-run verification succeeds.
	readiness, err = owner.GetRecoveryReadiness()
	if err != nil {
		t.Fatalf("GetRecoveryReadiness (after): %v", err)
	}
	if !readiness.V3RecoveryConfigured || readiness.Level != "high" {
		t.Fatalf("expected high v3 readiness after enroll, got %+v", readiness)
	}
	if err := owner.VerifyV3RecoveryKey(migrationTestPassword, totpCode(), kit.Key); err != nil {
		t.Fatalf("VerifyV3RecoveryKey: %v", err)
	}

	// Live v3 reads continue working immediately after DEK rotation + replica key rewrap.
	if liveAccs, err := owner.GetAccounts(); err != nil || len(liveAccs) == 0 {
		t.Fatalf("GetAccounts after v3 recovery enroll: count=%d err=%v", len(liveAccs), err)
	}

	// Log out and confirm VaultPublicStatus reports V3WorkspacePresent=true.
	owner.Logout()
	pub := owner.GetVaultStatus()
	if !pub.V3WorkspacePresent {
		t.Fatal("expected VaultPublicStatus.V3WorkspacePresent=true")
	}

	// Prepare + cancel leaves everything unchanged.
	cancelTok, err := owner.PrepareV3RecoveryKeyReset(kit.Key, totpCode(), rotatedTestPassword, rotatedTestPassword)
	if err != nil || cancelTok == "" {
		t.Fatalf("PrepareV3RecoveryKeyReset (cancel): %v", err)
	}
	owner.CancelV3RecoveryReset(cancelTok)
	if err := owner.ConfirmV3RecoveryReset(cancelTok); !errors.Is(err, errV3RecoveryExpired) {
		t.Fatalf("expected errV3RecoveryExpired after cancel, got %v", err)
	}

	// Prepare + expire fails safely.
	expTok, err := owner.PrepareV3RecoveryKeyReset(kit.Key, totpCode(), rotatedTestPassword, rotatedTestPassword)
	if err != nil {
		t.Fatalf("PrepareV3RecoveryKeyReset (expire): %v", err)
	}
	owner.mu.Lock()
	owner.pendingV3Recovery.expires = time.Now().Add(-time.Second)
	owner.mu.Unlock()
	if err := owner.ConfirmV3RecoveryReset(expTok); !errors.Is(err, errV3RecoveryExpired) {
		t.Fatalf("expected errV3RecoveryExpired, got %v", err)
	}

	// Real locked v3 password reset using Paper Key + 2FA backup code + new hint!
	token, err := owner.PrepareV3RecoveryKeyReset(kit.Key, backupCodes[0], rotatedTestPassword, rotatedTestPassword)
	if err != nil || token == "" {
		t.Fatalf("PrepareV3RecoveryKeyReset with backup code: %v", err)
	}
	if err := owner.ConfirmV3RecoveryResetWithHint(token, "set", "Тихий осенний причал"); err != nil {
		t.Fatalf("ConfirmV3RecoveryResetWithHint: %v", err)
	}

	// Open a brand new App instance, log in with NEW password, confirm backupCodes[0] was burned,
	// open v3 SQLite workspace with NEW password, and verify ALL v3 records survived!
	reopened := passwordChangeApp(t, engine)
	reopened.idleTimeout = 0
	if reopened.GetVaultStatus().MasterPasswordHint != "Тихий осенний причал" {
		t.Fatalf("expected updated hint after v3 reset, got %q", reopened.GetVaultStatus().MasterPasswordHint)
	}
	if _, err := reopened.LoginV2(migrationTestPassword); !errors.Is(err, ErrVaultV2Authentication) {
		t.Fatalf("old password still accepted after v3 reset: %v", err)
	}
	needs2FA, err := reopened.LoginV2(rotatedTestPassword)
	if err != nil || !needs2FA {
		t.Fatalf("LoginV2 with new password: needs=%v err=%v", needs2FA, err)
	}
	if err := reopened.Verify2FA(backupCodes[0]); err == nil {
		t.Fatal("consumed 2FA backup code accepted after v3 reset")
	}
	if err := reopened.Verify2FA(backupCodes[1]); err != nil {
		t.Fatalf("second 2FA backup code rejected after v3 reset: %v", err)
	}
	if err := reopened.OpenV3Devices(rotatedTestPassword, totpCode()); err != nil {
		t.Fatalf("OpenV3Devices after v3 password reset: %v", err)
	}
	accounts, err := reopened.GetAccounts()
	if err != nil {
		t.Fatalf("GetAccounts in reopened v3 workspace: %v", err)
	}
	foundMigrated := false
	for _, acc := range accounts {
		if acc.Title == "v3-before-recovery-enroll|||Work" {
			foundMigrated = true
		}
	}
	if !foundMigrated {
		t.Fatalf("v3 SQLite records did not survive password reset: count=%d", len(accounts))
	}

	// Old Paper Key must no longer work after being consumed.
	reopened.Logout()
	if _, err := reopened.PrepareV3RecoveryKeyReset(kit.Key, totpCode(), "Another-Synthetic-Password!", "Another-Synthetic-Password!"); !errors.Is(err, errRecoveryKeyUnavailable) {
		t.Fatalf("consumed v3 Paper Key was not revoked: %v", err)
	}
}

func TestV3RecoverySharesKitAndDisableRevokesAccess(t *testing.T) {
	owner, engine, original := passwordChangeFixture(t, true)
	owner.idleTimeout = 0
	totpCode := func() string { return currentCode(t, original.TwoFASecret) }
	deviceTestPrepare(t, owner, totpCode())

	kit, err := owner.CreateV3RecoverySharesKit(migrationTestPassword, totpCode())
	if err != nil {
		t.Fatalf("CreateV3RecoverySharesKit: %v", err)
	}
	if len(kit.Shares) != 3 {
		t.Fatalf("expected 3 share cards, got %d", len(kit.Shares))
	}
	if err := owner.VerifyV3RecoveryShares(migrationTestPassword, totpCode(), kit.Shares[0].Share, kit.Shares[2].Share); err != nil {
		t.Fatalf("VerifyV3RecoveryShares: %v", err)
	}

	// Disable v3 recovery and confirm shares are revoked while normal v3 open still works.
	if err := owner.DisableV3Recovery(migrationTestPassword, totpCode()); err != nil {
		t.Fatalf("DisableV3Recovery: %v", err)
	}
	if err := owner.VerifyV3RecoveryShares(migrationTestPassword, totpCode(), kit.Shares[0].Share, kit.Shares[1].Share); !errors.Is(err, errRecoveryKeyUnavailable) {
		t.Fatalf("revoked shares still verified: %v", err)
	}
	owner.Logout()
	if _, err := owner.PrepareV3RecoverySharesReset(kit.Shares[0].Share, kit.Shares[1].Share, totpCode(), rotatedTestPassword, rotatedTestPassword); !errors.Is(err, errRecoveryKeyUnavailable) {
		t.Fatalf("revoked shares staged reset: %v", err)
	}

	// Fresh app reopens v3 workspace cleanly with original password.
	reopened := passwordChangeApp(t, engine)
	if needs, err := reopened.LoginV2(migrationTestPassword); err != nil || !needs {
		t.Fatalf("LoginV2 after disable: needs=%v err=%v", needs, err)
	}
	if err := reopened.Verify2FA(totpCode()); err != nil {
		t.Fatalf("Verify2FA after disable: %v", err)
	}
	if err := reopened.OpenV3Devices(migrationTestPassword, totpCode()); err != nil {
		t.Fatalf("OpenV3Devices after DisableV3Recovery: %v", err)
	}
}

func TestV3RecoveryRejectsPlainV2Vault(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	if _, err := app.CreateV3RecoveryPaperKeyKit(migrationTestPassword, ""); !errors.Is(err, errV3RecoveryNotActive) {
		t.Fatalf("expected errV3RecoveryNotActive on plain v2 vault, got %v", err)
	}
	app.Logout()
	if _, err := app.PrepareV3RecoveryKeyReset("PSRK1-synthetic", "", rotatedTestPassword, rotatedTestPassword); !errors.Is(err, errV3RecoveryNotActive) {
		t.Fatalf("expected errV3RecoveryNotActive on locked plain v2 vault, got %v", err)
	}
}
