package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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

	// Set a hint before logout so we can verify recovery removes stale hints
	// and refuses setting a new hint during the recovery wizard.
	if _, err := owner.SetMasterPasswordHint(migrationTestPassword, totpCode(), "Старая подсказка", true); err != nil {
		t.Fatalf("SetMasterPasswordHint before v3 reset: %v", err)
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

	// Real locked v3 password reset using Paper Key + 2FA backup code.
	token, err := owner.PrepareV3RecoveryKeyReset(kit.Key, backupCodes[0], rotatedTestPassword, rotatedTestPassword)
	if err != nil || token == "" {
		t.Fatalf("PrepareV3RecoveryKeyReset with backup code: %v", err)
	}
	if err := owner.ConfirmV3RecoveryResetWithHint(token, "set", rotatedTestPassword); !errors.Is(err, errMasterHintSetDuringRecovery) {
		t.Fatalf("expected errMasterHintSetDuringRecovery for plaintext password hint in v3 reset, got %v", err)
	}
	if err := owner.ConfirmV3RecoveryResetWithHint(token, "set", "Тихий осенний причал"); !errors.Is(err, errMasterHintSetDuringRecovery) {
		t.Fatalf("expected errMasterHintSetDuringRecovery for neutral hint in v3 reset, got %v", err)
	}
	if err := owner.ConfirmV3RecoveryResetWithHint(token, "delete", ""); err != nil {
		t.Fatalf("ConfirmV3RecoveryResetWithHint delete: %v", err)
	}

	// Open a brand new App instance, log in with NEW password, confirm backupCodes[0] was burned,
	// open v3 SQLite workspace with NEW password, and verify ALL v3 records survived!
	reopened := passwordChangeApp(t, engine)
	reopened.idleTimeout = 0
	if reopened.GetVaultStatus().MasterPasswordHint != "" {
		t.Fatalf("expected stale hint removed after v3 reset, got %q", reopened.GetVaultStatus().MasterPasswordHint)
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

func TestV3RecoveryJournalReconcilesInterruptedCommitAndSurfacesRollbackError(t *testing.T) {
	owner, engine, original := passwordChangeFixture(t, true)
	owner.idleTimeout = 0
	totpCode := func() string { return currentCode(t, original.TwoFASecret) }
	if err := owner.AddAccount("v3-journal-sentinel|||Work", "bob@example.test", "SynthPass!2"); err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	deviceTestPrepare(t, owner, totpCode())

	kit, err := owner.CreateV3RecoveryPaperKeyKit(migrationTestPassword, totpCode())
	if err != nil {
		t.Fatalf("CreateV3RecoveryPaperKeyKit: %v", err)
	}
	dir, err := activeVaultStorageDirectory()
	if err != nil {
		t.Fatalf("activeVaultStorageDirectory: %v", err)
	}
	owner.Logout()

	// Stage a real v3 reset so we have valid replacement vault + workspace bytes.
	token, err := owner.PrepareV3RecoveryKeyReset(kit.Key, totpCode(), rotatedTestPassword, rotatedTestPassword)
	if err != nil {
		t.Fatalf("PrepareV3RecoveryKeyReset: %v", err)
	}
	owner.mu.Lock()
	pending := owner.pendingV3Recovery
	owner.mu.Unlock()

	wsDir := pending.wsDir
	wsPath := filepath.Join(wsDir, "workspace.v2.enc")
	vaultPath := filepath.Join(dir, dataFileV2)

	// Case 1: vault commit fails AND rollback fails -> rollback error MUST be surfaced
	// AND durable committed journal MUST remain on disk so next login converges cleanly.
	origWrite := v3WorkspaceWriteFile
	t.Cleanup(func() { v3WorkspaceWriteFile = origWrite })
	wsWrites := 0
	injectedVaultErr := errors.New("injected vault commit failure")
	injectedRollbackErr := errors.New("injected workspace rollback failure")
	v3WorkspaceWriteFile = func(path string, data []byte, beforeReplace func() error) error {
		if path == wsPath {
			wsWrites++
			if wsWrites == 2 {
				return injectedRollbackErr
			}
		}
		return origWrite(path, data, beforeReplace)
	}

	err = commitV3WorkspaceFiles(
		vaultPath, pending.disk.primary.hash.digest, pending.replacementVault, pending.disk.backup,
		wsPath, pending.wsOrig, pending.wsDigest, pending.replacementWS,
		pending.hasLocal, filepath.Join(wsDir, "local.v2.enc"), pending.localOrig, pending.localDigest, pending.replacementLocal,
		func() error { return injectedVaultErr },
	)
	v3WorkspaceWriteFile = origWrite
	if !errors.Is(err, injectedVaultErr) || !errors.Is(err, injectedRollbackErr) {
		t.Fatalf("expected both vault commit and rollback errors surfaced, got: %v", err)
	}
	owner.CancelV3RecoveryReset(token)

	// Right now workspace.v2.enc has the NEW password while vault.v2.enc still has the OLD password,
	// simulating an interrupted commit / power loss mid-switch. The committed journal must be on disk.
	jBytes, err := os.ReadFile(filepath.Join(wsDir, v3RecoveryJournalFile))
	if err != nil {
		t.Fatalf("expected committed recovery journal on disk, got: %v", err)
	}
	var j v3RecoveryJournal
	if err := json.Unmarshal(jBytes, &j); err != nil || j.Phase != "committed" {
		t.Fatalf("unexpected journal content: %+v err=%v", j, err)
	}
	curVault, _ := os.ReadFile(vaultPath)
	curWS, _ := os.ReadFile(wsPath)
	if hex.EncodeToString(sha256.New().Sum(nil)) == "" && len(curVault) == 0 {
		t.Fatal("unreachable")
	}
	if sha256.Sum256(curVault) != pending.disk.primary.hash.digest {
		t.Fatal("expected vault.v2.enc to still hold old bytes before reconciliation")
	}
	if sha256.Sum256(curWS) != sha256.Sum256(pending.replacementWS) {
		t.Fatal("expected workspace.v2.enc to hold new bytes before reconciliation")
	}

	// Next LoginV2 with the NEW password must automatically reconcile the journal,
	// roll vault.v2.enc forward, remove journal/stage files, and open both vault and v3 workspace!
	reopened := passwordChangeApp(t, engine)
	reopened.idleTimeout = 0
	needs2FA, err := reopened.LoginV2(rotatedTestPassword)
	if err != nil || !needs2FA {
		t.Fatalf("LoginV2 after interrupted commit failed: needs=%v err=%v", needs2FA, err)
	}
	if err := reopened.Verify2FA(totpCode()); err != nil {
		t.Fatalf("Verify2FA after journal reconciliation: %v", err)
	}
	if err := reopened.OpenV3Devices(rotatedTestPassword, totpCode()); err != nil {
		t.Fatalf("OpenV3Devices after journal reconciliation: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(wsDir, v3RecoveryJournalFile)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected recovery journal cleaned up after reconciliation, statErr=%v", statErr)
	}
	accounts, err := reopened.GetAccounts()
	if err != nil || len(accounts) == 0 {
		t.Fatalf("GetAccounts after journal reconciliation: count=%d err=%v", len(accounts), err)
	}
	found := false
	for _, acc := range accounts {
		if acc.Title == "v3-journal-sentinel|||Work" {
			found = true
		}
	}
	if !found {
		t.Fatal("v3 sentinel record missing after journal reconciliation")
	}
}

func TestV3RecoveryBackupWrittenBeforePrimaryFailureRollsBackBackupOrKeepsJournal(t *testing.T) {
	owner, engine, original := passwordChangeFixture(t, true)
	owner.idleTimeout = 0
	totpCode := func() string { return currentCode(t, original.TwoFASecret) }
	deviceTestPrepare(t, owner, totpCode())

	kit, err := owner.CreateV3RecoveryPaperKeyKit(migrationTestPassword, totpCode())
	if err != nil {
		t.Fatalf("CreateV3RecoveryPaperKeyKit: %v", err)
	}
	dir, err := activeVaultStorageDirectory()
	if err != nil {
		t.Fatalf("activeVaultStorageDirectory: %v", err)
	}
	owner.Logout()

	token, err := owner.PrepareV3RecoveryKeyReset(kit.Key, totpCode(), rotatedTestPassword, rotatedTestPassword)
	if err != nil {
		t.Fatalf("PrepareV3RecoveryKeyReset: %v", err)
	}
	owner.mu.Lock()
	pending := owner.pendingV3Recovery
	owner.mu.Unlock()
	wsDir := pending.wsDir
	wsPath := filepath.Join(wsDir, "workspace.v2.enc")
	vaultPath := filepath.Join(dir, dataFileV2)
	backupPath := vaultPath + ".bak"
	origBackupBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read initial backup: %v", err)
	}
	origBackupDigest := sha256.Sum256(origBackupBytes)

	// Subcase 1: backup (.bak) is overwritten with NEW vault bytes, then primary vault write fails.
	// Rollback MUST restore vault.v2.enc.bak back to OLD bytes too (no mixed backup!).
	injectedPrimaryErr := errors.New("injected primary write failure after backup replaced")
	err = commitV3WorkspaceFiles(
		vaultPath, pending.disk.primary.hash.digest, pending.replacementVault, pending.disk.backup,
		wsPath, pending.wsOrig, pending.wsDigest, pending.replacementWS,
		false, "", nil, [32]byte{}, nil,
		func() error {
			if wErr := writeFileAtomicChecked(backupPath, pending.replacementVault, func() error { return nil }); wErr != nil {
				return wErr
			}
			return injectedPrimaryErr
		},
	)
	if !errors.Is(err, injectedPrimaryErr) {
		t.Fatalf("expected injected primary error, got %v", err)
	}
	gotBackup, _ := os.ReadFile(backupPath)
	gotVault, _ := os.ReadFile(vaultPath)
	gotWS, _ := os.ReadFile(wsPath)
	if sha256.Sum256(gotBackup) != origBackupDigest {
		t.Fatal("vault.v2.enc.bak was left with NEW password after primary write failed and workspace rolled back")
	}
	if sha256.Sum256(gotVault) != pending.disk.primary.hash.digest {
		t.Fatal("vault.v2.enc changed unexpectedly")
	}
	if sha256.Sum256(gotWS) != pending.wsDigest {
		t.Fatal("workspace.v2.enc was not rolled back")
	}
	if _, statErr := os.Stat(filepath.Join(wsDir, v3RecoveryJournalFile)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("journal should be removed only after ALL files verified back at OLD, statErr=%v", statErr)
	}

	// Subcase 2: backup (.bak) was replaced with NEW, primary fails, AND rolling back .bak fails ->
	// journal MUST remain on disk so next LoginV2(NEW) reconciles ALL files (vault, backup, workspace) to NEW!
	origWrite := v3WorkspaceWriteFile
	t.Cleanup(func() { v3WorkspaceWriteFile = origWrite })
	injectedBackupRollbackErr := errors.New("injected backup rollback failure")
	v3WorkspaceWriteFile = func(path string, data []byte, beforeReplace func() error) error {
		if path == backupPath {
			return injectedBackupRollbackErr
		}
		return origWrite(path, data, beforeReplace)
	}
	err = commitV3WorkspaceFiles(
		vaultPath, pending.disk.primary.hash.digest, pending.replacementVault, pending.disk.backup,
		wsPath, pending.wsOrig, pending.wsDigest, pending.replacementWS,
		false, "", nil, [32]byte{}, nil,
		func() error {
			if wErr := origWrite(backupPath, pending.replacementVault, func() error { return nil }); wErr != nil {
				return wErr
			}
			return injectedPrimaryErr
		},
	)
	v3WorkspaceWriteFile = origWrite
	if !errors.Is(err, injectedPrimaryErr) || !errors.Is(err, injectedBackupRollbackErr) {
		t.Fatalf("expected both primary and backup rollback errors surfaced, got %v", err)
	}
	owner.CancelV3RecoveryReset(token)
	if _, statErr := os.Stat(filepath.Join(wsDir, v3RecoveryJournalFile)); statErr != nil {
		t.Fatalf("expected committed journal retained when backup rollback failed, got %v", statErr)
	}

	reopened := passwordChangeApp(t, engine)
	reopened.idleTimeout = 0
	if needs2FA, err := reopened.LoginV2(rotatedTestPassword); err != nil || !needs2FA {
		t.Fatalf("LoginV2 after retained journal failed: needs=%v err=%v", needs2FA, err)
	}
	if err := reopened.Verify2FA(totpCode()); err != nil {
		t.Fatalf("Verify2FA: %v", err)
	}
	if err := reopened.OpenV3Devices(rotatedTestPassword, totpCode()); err != nil {
		t.Fatalf("OpenV3Devices: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(wsDir, v3RecoveryJournalFile)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected journal cleaned up after reconciliation, statErr=%v", statErr)
	}
}

func TestV3RecoveryLocalDirSyncUncertainRollsBackLocalOrKeepsJournal(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "v3-workspace")
	if err := os.MkdirAll(wsDir, 0700); err != nil {
		t.Fatal(err)
	}
	rootDir := filepath.Dir(wsDir)
	vaultPath := filepath.Join(rootDir, dataFileV2)
	backupPath := vaultPath + ".bak"
	wsPath := filepath.Join(wsDir, "workspace.v2.enc")
	localPath := filepath.Join(wsDir, "local.v2.enc")

	vaultOld := []byte("vault-old-ciphertext")
	vaultNew := []byte("vault-new-ciphertext")
	wsOld := []byte("ws-old-ciphertext")
	wsNew := []byte("ws-new-ciphertext")
	localOld := []byte("local-old-ciphertext")
	localNew := []byte("local-new-ciphertext")

	for p, b := range map[string][]byte{
		vaultPath: vaultOld, backupPath: vaultOld, wsPath: wsOld, localPath: localOld,
	} {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	backupRev := recoveryKeyRevision{data: vaultOld, hash: revisionOf(vaultOld)}

	// Simulate local.v2.enc being replaced on disk followed by errVaultCommitUncertain
	// (directory sync failure right after replaceVaultFile).
	origWrite := v3WorkspaceWriteFile
	t.Cleanup(func() { v3WorkspaceWriteFile = origWrite })
	localWriteCount := 0
	v3WorkspaceWriteFile = func(path string, data []byte, beforeReplace func() error) error {
		if path == localPath {
			localWriteCount++
			if localWriteCount == 1 {
				if err := origWrite(path, data, beforeReplace); err != nil {
					return err
				}
				return errVaultCommitUncertain
			}
		}
		return origWrite(path, data, beforeReplace)
	}

	err := commitV3WorkspaceFiles(
		vaultPath, sha256.Sum256(vaultOld), vaultNew, backupRev,
		wsPath, wsOld, sha256.Sum256(wsOld), wsNew,
		true, localPath, localOld, sha256.Sum256(localOld), localNew,
		func() error { return nil },
	)
	v3WorkspaceWriteFile = origWrite
	if !errors.Is(err, errVaultCommitUncertain) {
		t.Fatalf("expected errVaultCommitUncertain, got %v", err)
	}
	// local.v2.enc MUST have been rolled back to localOld (NOT left at localNew!).
	gotLocal, _ := os.ReadFile(localPath)
	gotWS, _ := os.ReadFile(wsPath)
	gotVault, _ := os.ReadFile(vaultPath)
	if sha256.Sum256(gotLocal) != sha256.Sum256(localOld) {
		t.Fatal("local.v2.enc was left with NEW bytes after dir-sync error")
	}
	if sha256.Sum256(gotWS) != sha256.Sum256(wsOld) || sha256.Sum256(gotVault) != sha256.Sum256(vaultOld) {
		t.Fatal("workspace or vault inconsistent after local.v2.enc rollback")
	}
	if _, statErr := os.Stat(filepath.Join(wsDir, v3RecoveryJournalFile)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected journal cleaned up after full verified rollback, statErr=%v", statErr)
	}
}
