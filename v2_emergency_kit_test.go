package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryReadinessProgressionAndHonestLevels(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	fake := newFakeWebAuthnAuthenticator("Synthetic Hello", 0x33)
	active := fake
	installFakeWebAuthn(t, &active)

	// 1. Fresh v2 vault with no recovery factors -> low level.
	r, err := app.GetRecoveryReadiness()
	if err != nil {
		t.Fatalf("GetRecoveryReadiness (fresh): %v", err)
	}
	if !r.V2Active || r.V3Blocked || r.RecoveryKeyConfigured || r.AuthRecoveryConfigured || r.Level != "low" {
		t.Fatalf("expected low readiness on fresh vault, got %+v", r)
	}
	if len(r.Recommendations) == 0 {
		t.Fatal("expected actionable recommendations on fresh vault")
	}

	// 2. Enable 2FA without backup codes (legacy path ConfirmAndEnable2FA) + Paper Key -> medium (missing 2FA backup codes).
	setup, err := app.Generate2FA()
	if err != nil {
		t.Fatalf("Generate2FA: %v", err)
	}
	if err := app.ConfirmAndEnable2FA(setup.Secret, currentCode(t, setup.Secret)); err != nil {
		t.Fatalf("ConfirmAndEnable2FA: %v", err)
	}
	if _, err := app.CreatePaperKeyKit(migrationTestPassword, currentCode(t, setup.Secret)); err != nil {
		t.Fatalf("CreatePaperKeyKit: %v", err)
	}
	r, err = app.GetRecoveryReadiness()
	if err != nil {
		t.Fatalf("GetRecoveryReadiness (paper key, 0 backup codes): %v", err)
	}
	if !r.RecoveryKeyConfigured || !r.TwoFAEnabled || r.TwoFABackupRemaining != 0 || r.Level != "medium" {
		t.Fatalf("expected medium readiness when 2FA has 0 backup codes, got %+v", r)
	}

	// 3. Issue 8 backup codes -> high level!
	if _, err := app.GenerateTwoFABackupCodes(migrationTestPassword, currentCode(t, setup.Secret)); err != nil {
		t.Fatalf("GenerateTwoFABackupCodes: %v", err)
	}
	r, err = app.GetRecoveryReadiness()
	if err != nil {
		t.Fatalf("GetRecoveryReadiness (paper key + 8 backup codes): %v", err)
	}
	if r.TwoFABackupRemaining != twoFABackupCodeCount || r.Level != "high" {
		t.Fatalf("expected high readiness with paper key + 8 backup codes + .bak, got %+v", r)
	}

	// 4. Add WebAuthn PRF authenticator -> score reaches 100 and label is reflected.
	if _, err := app.RegisterAuthRecovery(migrationTestPassword, currentCode(t, setup.Secret), "Office PC"); err != nil {
		t.Fatalf("RegisterAuthRecovery: %v", err)
	}
	r, err = app.GetRecoveryReadiness()
	if err != nil {
		t.Fatalf("GetRecoveryReadiness (full): %v", err)
	}
	if !r.AuthRecoveryConfigured || r.AuthRecoveryLabel != "Office PC" || r.Score != 100 || r.Level != "high" {
		t.Fatalf("expected score=100 high readiness, got %+v", r)
	}

	// 5. Locked vault rejects GetRecoveryReadiness.
	app.Logout()
	if _, err := app.GetRecoveryReadiness(); err == nil {
		t.Fatal("expected GetRecoveryReadiness to fail when locked")
	}
}

func TestCreatePaperKeyKitProducesValidQRAndResetsVault(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)

	// Wrong password fails cleanly.
	if _, err := app.CreatePaperKeyKit("wrong-password", ""); !errors.Is(err, ErrVaultV2Authentication) {
		t.Fatalf("expected auth error for wrong password, got %v", err)
	}

	kit, err := app.CreatePaperKeyKit(migrationTestPassword, "")
	if err != nil {
		t.Fatalf("CreatePaperKeyKit: %v", err)
	}
	if !strings.HasPrefix(kit.Key, "PSRK1-") {
		t.Fatalf("unexpected Paper Key prefix: %q", kit.Key)
	}
	if len(kit.KeyID) != 9 || kit.KeyID[4] != '-' {
		t.Fatalf("unexpected KeyID format: %q", kit.KeyID)
	}
	if !strings.HasPrefix(kit.QRCode, "data:image/png;base64,") {
		t.Fatalf("unexpected QR data URL prefix")
	}
	rawPNG, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(kit.QRCode, "data:image/png;base64,"))
	if err != nil || len(rawPNG) < 100 || !bytes.HasPrefix(rawPNG, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("QR PNG invalid: len=%d err=%v", len(rawPNG), err)
	}

	// Plaintext paper key must never exist on disk in vault directory.
	dir, err := activeVaultStorageDirectory()
	if err != nil {
		t.Fatalf("activeVaultStorageDirectory: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		if bytes.Contains(data, []byte(kit.Key)) {
			t.Fatalf("plaintext Paper Key leaked into disk file %s", entry.Name())
		}
	}

	// Dry-run VerifyRecoveryKey passes with the Paper Key.
	if err := app.VerifyRecoveryKey(migrationTestPassword, "", kit.Key); err != nil {
		t.Fatalf("VerifyRecoveryKey with Paper Key: %v", err)
	}

	// Full locked password reset succeeds with the Paper Key.
	app.Logout()
	token, err := app.PrepareRecoveryKeyReset(kit.Key, "", rotatedTestPassword, rotatedTestPassword, false)
	if err != nil || token == "" {
		t.Fatalf("PrepareRecoveryKeyReset with Paper Key: %v", err)
	}
	if err := app.ConfirmRecoveryKeyReset(token); err != nil {
		t.Fatalf("ConfirmRecoveryKeyReset: %v", err)
	}
	reopened := passwordChangeApp(t, engine)
	if needs, err := reopened.LoginV2(rotatedTestPassword); err != nil || needs {
		t.Fatalf("LoginV2 after Paper Key reset: needs=%v err=%v", needs, err)
	}
}

func TestCreateRecoverySharesKitProducesThreeQRCardsAndResetsVault(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)

	kit, err := app.CreateRecoverySharesKit(migrationTestPassword, "")
	if err != nil {
		t.Fatalf("CreateRecoverySharesKit: %v", err)
	}
	if len(kit.Shares) != 3 {
		t.Fatalf("expected 3 share cards, got %d", len(kit.Shares))
	}
	if len(kit.KitID) != 9 || kit.KitID[4] != '-' {
		t.Fatalf("unexpected KitID format: %q", kit.KitID)
	}
	for i, card := range kit.Shares {
		if card.Index != i+1 || card.Total != 3 {
			t.Fatalf("unexpected share card numbering: %+v", card)
		}
		if !strings.HasPrefix(card.Share, "PSRS1-") {
			t.Fatalf("unexpected share prefix: %q", card.Share)
		}
		if !strings.HasPrefix(card.QRCode, "data:image/png;base64,") {
			t.Fatalf("share %d missing QR data URL", i+1)
		}
	}

	// Verify any 2 of 3 shares work for dry-run verification and locked reset.
	if err := app.VerifyRecoveryKeyShares(migrationTestPassword, "", kit.Shares[0].Share, kit.Shares[2].Share); err != nil {
		t.Fatalf("VerifyRecoveryKeyShares: %v", err)
	}
	app.Logout()
	token, err := app.PrepareRecoverySharesReset(kit.Shares[1].Share, kit.Shares[2].Share, "", rotatedTestPassword, rotatedTestPassword, false)
	if err != nil || token == "" {
		t.Fatalf("PrepareRecoverySharesReset: %v", err)
	}
	if err := app.ConfirmRecoveryKeyReset(token); err != nil {
		t.Fatalf("ConfirmRecoveryKeyReset: %v", err)
	}
	reopened := passwordChangeApp(t, engine)
	if needs, err := reopened.LoginV2(rotatedTestPassword); err != nil || needs {
		t.Fatalf("LoginV2 after Shares Kit reset: needs=%v err=%v", needs, err)
	}
}

func TestEmergencyKitBlockedInV3Workspace(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	dir, err := activeVaultStorageDirectory()
	if err != nil {
		t.Fatalf("activeVaultStorageDirectory: %v", err)
	}
	v3Dir := filepath.Join(dir, "v3-workspace")
	if err := os.MkdirAll(v3Dir, 0700); err != nil {
		t.Fatalf("mkdir v3-workspace: %v", err)
	}
	if err := os.WriteFile(filepath.Join(v3Dir, "workspace.v2.enc"), []byte("synthetic-v3"), 0600); err != nil {
		t.Fatalf("write stub workspace.v2.enc: %v", err)
	}

	if _, err := app.CreatePaperKeyKit(migrationTestPassword, ""); !errors.Is(err, errDeviceRekey) {
		t.Fatalf("CreatePaperKeyKit on v3 error = %v, want %v", err, errDeviceRekey)
	}
	if _, err := app.CreateRecoverySharesKit(migrationTestPassword, ""); !errors.Is(err, errDeviceRekey) {
		t.Fatalf("CreateRecoverySharesKit on v3 error = %v, want %v", err, errDeviceRekey)
	}
	r, err := app.GetRecoveryReadiness()
	if err != nil {
		t.Fatalf("GetRecoveryReadiness on v3: %v", err)
	}
	if !r.V3Blocked {
		t.Fatal("expected V3Blocked=true in GetRecoveryReadiness")
	}
}
