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
	"unicode/utf8"

	"github.com/pquerna/otp/totp"
	"password-saver/crypto"
	cryptov2 "password-saver/crypto/v2"
)

func TestMasterPasswordHintGeneratorThemesAndNonSecret(t *testing.T) {
	app := NewApp()
	themes := app.ListMasterPasswordHintThemes()
	if len(themes) < 5 {
		t.Fatalf("expected at least 5 hint themes, got %d", len(themes))
	}
	for _, theme := range themes {
		phrase, err := app.GenerateMasterPasswordHint(theme.ID)
		if err != nil {
			t.Fatalf("GenerateMasterPasswordHint(%q): %v", theme.ID, err)
		}
		if strings.TrimSpace(phrase) == "" || !utf8.ValidString(phrase) || utf8.RuneCountInString(phrase) > maxMasterHintRunes {
			t.Fatalf("invalid generated phrase for %q: %q", theme.ID, phrase)
		}
	}
	if _, err := app.GenerateMasterPasswordHint("nonexistent-theme"); !errors.Is(err, errMasterHintUnknownTheme) {
		t.Fatalf("expected errMasterHintUnknownTheme, got %v", err)
	}
}

func TestMasterPasswordHintValidationEmptyLongControlHTMLAndNonDisclosure(t *testing.T) {
	// Empty & whitespace
	for _, bad := range []string{"", "   ", "\t\r\n"} {
		if _, err := sanitizeMasterHintText(bad); !errors.Is(err, errMasterHintEmpty) {
			t.Fatalf("expected errMasterHintEmpty for %q, got %v", bad, err)
		}
	}
	// Exact 160 runes OK; 161 runes rejected
	exact160 := strings.Repeat("а", maxMasterHintRunes)
	if cleaned, err := sanitizeMasterHintText(exact160); err != nil || cleaned != exact160 {
		t.Fatalf("expected exact 160 runes valid, got %q err=%v", cleaned, err)
	}
	tooLong161 := strings.Repeat("а", maxMasterHintRunes+1)
	if _, err := sanitizeMasterHintText(tooLong161); !errors.Is(err, errMasterHintTooLong) {
		t.Fatalf("expected errMasterHintTooLong for 161 runes, got %v", err)
	}
	// Control chars and BiDi override rejected
	for _, bad := range []string{"hello\x00world", "bad\x1btext", "spoof\u202Etext"} {
		if _, err := sanitizeMasterHintText(bad); !errors.Is(err, errMasterHintInvalidChars) {
			t.Fatalf("expected errMasterHintInvalidChars for %q, got %v", bad, err)
		}
	}
	// Multiline whitespace collapses cleanly; HTML stays literal plain text
	rawHTML := "  <b>Сосновый</b>\n\t<script>alert(1)</script> берег  "
	cleanedHTML, err := sanitizeMasterHintText(rawHTML)
	if err != nil || cleanedHTML != "<b>Сосновый</b> <script>alert(1)</script> берег" {
		t.Fatalf("unexpected HTML plain-text sanitization: %q err=%v", cleanedHTML, err)
	}

	// Non-disclosure guard rejects password words, prefix, suffix, digit runs, and fragments
	const pw = "SyntheticFalcon!2026#Ocean"
	revealing := []string{
		"Мой пароль SyntheticFalcon!2026#Ocean",
		"Начинается на syn",
		"Заканчивается на ean",
		"Образ с словом falcon в центре",
		"Год 2026 на календаре",
		"Фрагмент thet где-то рядом",
	}
	for _, badHint := range revealing {
		if !hintRevealsPassword(badHint, pw) {
			t.Fatalf("expected hintRevealsPassword=true for %q", badHint)
		}
	}
	safe := []string{
		"Сосновый берег после утреннего дождя",
		"Старый маяк на каменистом мысе",
		"Теплая кружка чая на деревянном столе",
	}
	for _, okHint := range safe {
		if hintRevealsPassword(okHint, pw) {
			t.Fatalf("expected neutral hint %q to be allowed", okHint)
		}
	}
}

func TestMasterPasswordHintCreateSeparateVsLoginEditDeleteAndFilePrivacy(t *testing.T) {
	// 1. Create v2 vault with "separate" mode -> login screen remains completely ordinary (no hint file).
	dirSeparate := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")
	restore := setStorageDirectoryOverrideForTest(dirSeparate)
	defer restore()

	app := NewApp()
	const pass = "Synthetic-Master-Alpha-987!"
	if err := app.CreateV2VaultWithHint(pass, "separate", "Сосновый берег после дождя"); err != nil {
		t.Fatalf("CreateV2VaultWithHint separate: %v", err)
	}
	st := app.GetVaultStatus()
	if st.State != VaultStateV2Active || st.MasterPasswordHint != "" {
		t.Fatalf("separate mode must leave login screen plain, got %+v", st)
	}
	if _, err := os.Stat(masterHintPath(dirSeparate)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("separate mode must not create %s", masterHintFile)
	}

	// 2. Create v2 vault with "set" mode -> password fragment rejected BEFORE creating vault; neutral hint succeeds.
	dirLogin := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")
	restore2 := setStorageDirectoryOverrideForTest(dirLogin)
	defer restore2()
	app2 := NewApp()
	if err := app2.CreateV2VaultWithHint(pass, "set", "Подсказка содержит Alpha"); !errors.Is(err, errMasterHintRevealsPassword) {
		t.Fatalf("revealing hint must fail before creation, got %v", err)
	}
	if stUninit := app2.GetVaultStatus(); stUninit.State != VaultStateUninitialized {
		t.Fatalf("failed hint validation must not initialize vault: %+v", stUninit)
	}
	const neutralHint = "Старый маяк на каменистом мысе"
	if err := app2.CreateV2VaultWithHint(pass, "set", neutralHint); err != nil {
		t.Fatalf("CreateV2VaultWithHint login-visible: %v", err)
	}
	// Verify on locked login screen.
	stLogin := app2.GetVaultStatus()
	if stLogin.State != VaultStateV2Active || stLogin.MasterPasswordHint != neutralHint {
		t.Fatalf("expected login hint %q, got %+v", neutralHint, stLogin)
	}

	// Verify hint file contains ZERO master password or password-derived hashes/stats.
	rawFile, err := os.ReadFile(masterHintPath(dirLogin))
	if err != nil {
		t.Fatalf("read hint file: %v", err)
	}
	pwHash := sha256.Sum256([]byte(pass))
	if strings.Contains(string(rawFile), pass) ||
		strings.Contains(strings.ToLower(string(rawFile)), "alpha") ||
		strings.Contains(string(rawFile), hex.EncodeToString(pwHash[:])) {
		t.Fatalf("hint file leaked password or derivative: %s", rawFile)
	}
	var fields map[string]any
	if err := json.Unmarshal(rawFile, &fields); err != nil {
		t.Fatalf("unmarshal hint file: %v", err)
	}
	for k := range fields {
		switch k {
		case "format", "version", "mode", "text", "updatedAt":
		default:
			t.Fatalf("unexpected field %q in hint file: %s", k, rawFile)
		}
	}

	// 3. Locked state cannot read settings status, edit, or delete.
	if _, err := app2.GetMasterPasswordHintStatus(); !errors.Is(err, errMasterHintLocked) {
		t.Fatalf("locked GetMasterPasswordHintStatus must fail, got %v", err)
	}
	if _, err := app2.SetMasterPasswordHint(pass, "", "Другой образ", true); !errors.Is(err, errMasterHintLocked) {
		t.Fatalf("locked SetMasterPasswordHint must fail, got %v", err)
	}
	if err := app2.DeleteMasterPasswordHint(pass, ""); !errors.Is(err, errMasterHintLocked) {
		t.Fatalf("locked DeleteMasterPasswordHint must fail, got %v", err)
	}

	// 4. Unlock, enable TOTP, test edit/delete require valid password + TOTP.
	if _, err := app2.LoginV2(pass); err != nil {
		t.Fatalf("LoginV2: %v", err)
	}
	defer app2.Logout()
	app2.idleTimeout = 0

	// Wrong password rejected; existing hint intact.
	if _, err := app2.SetMasterPasswordHint("Wrong-Password-123!", "", "Новый нейтральный образ", true); err == nil {
		t.Fatal("wrong password must fail SetMasterPasswordHint")
	}
	// Enable TOTP to test 2FA enforcement on hint edit/delete.
	gen2FA, err := app2.Generate2FA()
	if err != nil {
		t.Fatalf("Generate2FA: %v", err)
	}
	code, err := totp.GenerateCode(gen2FA.Secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	if err := app2.ConfirmAndEnable2FA(gen2FA.Secret, code); err != nil {
		t.Fatalf("ConfirmAndEnable2FA: %v", err)
	}
	if _, err := app2.SetMasterPasswordHint(pass, "000000", "Тихая тропа вдоль ручья", true); err == nil {
		t.Fatal("wrong TOTP must fail SetMasterPasswordHint")
	}
	// Valid password + TOTP edits hint (including literal HTML text).
	const editedHint = "<b>Тихая тропа</b> вдоль горного ручья"
	code, _ = totp.GenerateCode(gen2FA.Secret, time.Now())
	updated, err := app2.SetMasterPasswordHint(pass, code, editedHint, true)
	if err != nil || !updated.Configured || updated.Text != editedHint {
		t.Fatalf("SetMasterPasswordHint edit failed: %+v err=%v", updated, err)
	}
	// Lock & confirm updated hint is shown on login screen.
	app2.Logout()
	if stAfterEdit := app2.GetVaultStatus(); stAfterEdit.MasterPasswordHint != editedHint {
		t.Fatalf("expected edited hint on login screen, got %+v", stAfterEdit)
	}

	// Unlock again and delete hint -> login screen returns to ordinary state.
	req2FA, err := app2.LoginV2(pass)
	if err != nil || !req2FA {
		t.Fatalf("LoginV2 with 2FA: req=%v err=%v", req2FA, err)
	}
	code, _ = totp.GenerateCode(gen2FA.Secret, time.Now())
	if err := app2.Verify2FA(code); err != nil {
		t.Fatalf("Verify2FA: %v", err)
	}
	code, _ = totp.GenerateCode(gen2FA.Secret, time.Now())
	if err := app2.DeleteMasterPasswordHint(pass, code); err != nil {
		t.Fatalf("DeleteMasterPasswordHint: %v", err)
	}
	app2.Logout()
	if stAfterDel := app2.GetVaultStatus(); stAfterDel.MasterPasswordHint != "" {
		t.Fatalf("deleted hint must disappear from login screen, got %+v", stAfterDel)
	}
}

func TestMasterPasswordHintPasswordChangeAndRecoveryReset(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")
	restore := setStorageDirectoryOverrideForTest(dir)
	defer restore()

	const pass1 = "Synthetic-Original-Pass-11!"
	const pass2 = "Synthetic-Second-Pass-22!"
	const pass3 = "Synthetic-Recovered-Pass-33!"
	const hint1 = "Каменный мост через тихую реку"
	const hint2 = "Запах хвои в прохладных сумерках"
	const hint3 = "Теплая кружка чая на деревянном столе"

	app := NewApp()
	if err := app.CreateV2VaultWithHint(pass1, "set", hint1); err != nil {
		t.Fatalf("CreateV2VaultWithHint: %v", err)
	}
	if _, err := app.LoginV2(pass1); err != nil {
		t.Fatalf("LoginV2: %v", err)
	}
	app.idleTimeout = 0

	// 1. Failed password change (wrong current password) must NOT touch existing hint!
	if err := app.ChangeMasterPasswordWithHint("Wrong-Current-Pass!", pass2, pass2, "", "delete", ""); err == nil {
		t.Fatal("wrong current password must fail ChangeMasterPasswordWithHint")
	}
	if st := app.GetVaultStatus(); st.MasterPasswordHint != hint1 {
		t.Fatalf("failed password change altered hint: %+v", st)
	}

	// 2. Password change with hint revealing new password must fail BEFORE changing password!
	if err := app.ChangeMasterPasswordWithHint(pass1, pass2, pass2, "", "set", "Фраза с Second внутри"); !errors.Is(err, errMasterHintRevealsPassword) {
		t.Fatalf("expected errMasterHintRevealsPassword, got %v", err)
	}
	if st := app.GetVaultStatus(); st.MasterPasswordHint != hint1 {
		t.Fatalf("rejected hint change altered hint: %+v", st)
	}

	// 3. Successful password change with new confirmed hint updates both password and hint.
	if err := app.ChangeMasterPasswordWithHint(pass1, pass2, pass2, "", "set", hint2); err != nil {
		t.Fatalf("ChangeMasterPasswordWithHint set: %v", err)
	}
	if st := app.GetVaultStatus(); st.MasterPasswordHint != hint2 {
		t.Fatalf("expected updated hint %q after password change, got %+v", hint2, st)
	}

	// 4. Create recovery shares under pass2, lock, test prepare + cancel leaves hint2 intact!
	if _, err := app.LoginV2(pass2); err != nil {
		t.Fatalf("LoginV2 pass2: %v", err)
	}
	shares, err := app.CreateRecoveryKeyShares(pass2, "")
	if err != nil || len(shares) != 3 {
		t.Fatalf("CreateRecoveryKeyShares: %v", err)
	}
	app.Logout()

	tokenCancel, err := app.PrepareRecoverySharesReset(shares[0], shares[1], "", pass3, pass3, false)
	if err != nil {
		t.Fatalf("PrepareRecoverySharesReset cancel: %v", err)
	}
	app.CancelRecoveryKeyReset(tokenCancel)
	if st := app.GetVaultStatus(); st.MasterPasswordHint != hint2 {
		t.Fatalf("cancelled recovery reset altered hint: %+v", st)
	}

	// 5. Setting a hint during recovery reset must be rejected so a reset password
	// can never be written in plaintext without password-vs-hint verification.
	tokenSet, err := app.PrepareRecoverySharesReset(shares[0], shares[2], "", pass3, pass3, false)
	if err != nil {
		t.Fatalf("PrepareRecoverySharesReset set: %v", err)
	}
	if err := app.ConfirmRecoveryKeyResetWithHint(tokenSet, "set", pass3); !errors.Is(err, errMasterHintSetDuringRecovery) {
		t.Fatalf("expected errMasterHintSetDuringRecovery for plaintext password hint during recovery, got %v", err)
	}
	if err := app.ConfirmRecoveryKeyResetWithHint(tokenSet, "set", hint3); !errors.Is(err, errMasterHintSetDuringRecovery) {
		t.Fatalf("expected errMasterHintSetDuringRecovery for neutral hint during recovery, got %v", err)
	}
	if st := app.GetVaultStatus(); st.MasterPasswordHint != hint2 {
		t.Fatalf("rejected recovery hint altered hint: %+v", st)
	}
	// Confirming recovery reset with "delete" removes the stale hint cleanly.
	if err := app.ConfirmRecoveryKeyResetWithHint(tokenSet, "delete", ""); err != nil {
		t.Fatalf("ConfirmRecoveryKeyResetWithHint delete: %v", err)
	}
	if st := app.GetVaultStatus(); st.MasterPasswordHint != "" {
		t.Fatalf("expected stale hint removed after recovery reset, got %+v", st)
	}

	// 6. After signing in with the new password, setting a hint validates against pass3.
	if _, err := app.LoginV2(pass3); err != nil {
		t.Fatalf("LoginV2 pass3: %v", err)
	}
	if _, err := app.SetMasterPasswordHint(pass3, "", pass3, true); !errors.Is(err, errMasterHintRevealsPassword) {
		t.Fatalf("expected errMasterHintRevealsPassword after re-login, got %v", err)
	}
	if _, err := app.SetMasterPasswordHint(pass3, "", hint3, true); err != nil {
		t.Fatalf("SetMasterPasswordHint after re-login: %v", err)
	}
	if st := app.GetVaultStatus(); st.MasterPasswordHint != hint3 {
		t.Fatalf("expected hint3 after re-login set, got %+v", st)
	}
	if err := app.ChangeMasterPasswordWithHint(pass3, pass1, pass1, "", "delete", ""); err != nil {
		t.Fatalf("ChangeMasterPasswordWithHint delete: %v", err)
	}
	if st := app.GetVaultStatus(); st.MasterPasswordHint != "" {
		t.Fatalf("expected hint deleted after password change, got %+v", st)
	}
}

func TestMasterPasswordHintMultiProfileCopyLegacyV1AndMigration(t *testing.T) {
	// 1. Two independent profiles A & B + copy of A: strict per-profile binding.
	dirA := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")
	dirB := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")
	dirCopy := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")

	const passA = "Synthetic-ProfileA-Pass-1!"
	const passB = "Synthetic-ProfileB-Pass-2!"
	const hintA = "Фонарь на тихой площади старого города"
	const hintB = "Закладка в середине любимого романа"

	restore := setStorageDirectoryOverrideForTest(dirA)
	appA := NewApp()
	if err := appA.CreateV2VaultWithHint(passA, "set", hintA); err != nil {
		t.Fatalf("CreateV2VaultWithHint A: %v", err)
	}
	restore()

	restore = setStorageDirectoryOverrideForTest(dirB)
	appB := NewApp()
	if err := appB.CreateV2VaultWithHint(passB, "set", hintB); err != nil {
		t.Fatalf("CreateV2VaultWithHint B: %v", err)
	}
	if stB := appB.GetVaultStatus(); stB.MasterPasswordHint != hintB {
		t.Fatalf("profile B expected %q, got %+v", hintB, stB)
	}
	restore()

	// Switch back to A -> still sees ONLY hintA!
	restore = setStorageDirectoryOverrideForTest(dirA)
	if stA := appA.GetVaultStatus(); stA.MasterPasswordHint != hintA {
		t.Fatalf("profile A expected %q, got %+v", hintA, stA)
	}
	// Copy profile A files to dirCopy.
	if err := os.MkdirAll(dirCopy, 0700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dirA)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dirA, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dirCopy, e.Name()), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	restore()

	// Edit hint on dirCopy -> dirA must remain untouched!
	restore = setStorageDirectoryOverrideForTest(dirCopy)
	appCopy := NewApp()
	if stCopy := appCopy.GetVaultStatus(); stCopy.MasterPasswordHint != hintA {
		t.Fatalf("copied profile must retain hintA, got %+v", stCopy)
	}
	if _, err := appCopy.LoginV2(passA); err != nil {
		t.Fatalf("LoginV2 copy: %v", err)
	}
	if err := appCopy.DeleteMasterPasswordHint(passA, ""); err != nil {
		t.Fatalf("DeleteMasterPasswordHint copy: %v", err)
	}
	appCopy.Logout()
	if stCopyAfter := appCopy.GetVaultStatus(); stCopyAfter.MasterPasswordHint != "" {
		t.Fatalf("expected copy hint deleted, got %+v", stCopyAfter)
	}
	restore()

	restore = setStorageDirectoryOverrideForTest(dirA)
	if stAStill := appA.GetVaultStatus(); stAStill.MasterPasswordHint != hintA {
		t.Fatalf("editing copied profile must not alter original profile A: %+v", stAStill)
	}
	restore()

	// 2. Legacy v1 profile supports setting, login display, and storage migration preserving hint!
	legacyDir := filepath.Join(t.TempDir(), "legacy-v1-app")
	if err := os.MkdirAll(legacyDir, 0700); err != nil {
		t.Fatal(err)
	}
	const legacyPass = "Legacy-V1-Master-Pass-77!"
	const legacyHint = "Билет на утренний поезд у окна"
	cm, err := crypto.NewCryptoManager(legacyPass)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveVaultToPath(filepath.Join(legacyDir, dataFile), cm, &Vault{Accounts: []Account{{ID: "1", Title: "Legacy|||Общие", Login: "old@test", Password: "p"}}}); err != nil {
		t.Fatal(err)
	}
	cm.Wipe()
	if _, err := writeMasterHintRecord(legacyDir, legacyHint); err != nil {
		t.Fatalf("write legacy hint: %v", err)
	}

	targetDir := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")
	restoreTarget := setStorageDirectoryOverrideForTest(targetDir)
	defer restoreTarget()
	oldProvider := legacyDirectoryProvider
	legacyDirectoryProvider = func(string) ([]string, error) { return []string{legacyDir}, nil }
	defer func() { legacyDirectoryProvider = oldProvider }()

	migApp := NewApp()
	migApp.v2Engine, _ = cryptov2.NewEngine(cryptov2.Options{})
	token, err := migApp.PrepareStorageLocationMigration(legacyPass, "")
	if err != nil {
		t.Fatalf("PrepareStorageLocationMigration: %v", err)
	}
	if err := migApp.ConfirmStorageLocationMigration(token); err != nil {
		t.Fatalf("ConfirmStorageLocationMigration: %v", err)
	}
	// After migration, targetDir must pass strict allowlist & display legacyHint on login screen!
	if loc := migApp.GetStorageLocationStatus(); loc.State != "ready" {
		t.Fatalf("migrated storage status must be ready, got %+v", loc)
	}
	if stMig := migApp.GetVaultStatus(); stMig.State != VaultStateV1Active || stMig.MasterPasswordHint != legacyHint {
		t.Fatalf("migrated legacy profile must preserve hint %q, got %+v", legacyHint, stMig)
	}
	// Unlock migrated v1 profile and edit hint from Settings!
	if _, err := migApp.Login(legacyPass); err != nil {
		t.Fatalf("Login migrated v1: %v", err)
	}
	if _, err := migApp.SetMasterPasswordHint(legacyPass, "", "Первый снег на ветках старой ели", true); err != nil {
		t.Fatalf("SetMasterPasswordHint on v1: %v", err)
	}
	migApp.Logout()
	if stV1 := migApp.GetVaultStatus(); stV1.MasterPasswordHint != "Первый снег на ветках старой ели" {
		t.Fatalf("expected updated v1 hint, got %+v", stV1)
	}
}
