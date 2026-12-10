package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeamlessV3AutoOpenWithoutAndWith2FA(t *testing.T) {
	// 1. Without 2FA: LoginV2 automatically opens the v3 workspace.
	owner, engine, _ := passwordChangeFixture(t, false)
	owner.idleTimeout = 0
	if err := owner.AddAccount("v3-seamless-record|||Работа", "dev@example.test", "SynthPass!94"); err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	deviceTestPrepare(t, owner, "")
	owner.Logout()

	reopened := passwordChangeApp(t, engine)
	needs2FA, err := reopened.LoginV2(migrationTestPassword)
	if err != nil || needs2FA {
		t.Fatalf("LoginV2 (no 2FA): needs=%v err=%v", needs2FA, err)
	}
	// GetAccounts works immediately without calling OpenV3Devices!
	accs, err := reopened.GetAccounts()
	if err != nil {
		t.Fatalf("GetAccounts immediately after LoginV2 on v3: %v", err)
	}
	found := false
	for _, a := range accs {
		if a.Title == "v3-seamless-record|||Работа" {
			found = true
		}
	}
	if !found {
		t.Fatalf("v3 SQLite record missing after seamless LoginV2: count=%d", len(accs))
	}
	reopened.Logout()

	// 2. With 2FA: SQLite stays closed during pending 2FA, opens automatically on Verify2FA!
	owner2, engine2, original2 := passwordChangeFixture(t, true)
	owner2.idleTimeout = 0
	totpCode := func() string { return currentCode(t, original2.TwoFASecret) }
	if err := owner2.AddAccount("v3-2fa-record|||Работа", "sec@example.test", "SynthPass!2FA"); err != nil {
		t.Fatalf("AddAccount (2FA): %v", err)
	}
	deviceTestPrepare(t, owner2, totpCode())
	owner2.Logout()

	reopened2 := passwordChangeApp(t, engine2)
	needs2FA, err = reopened2.LoginV2(migrationTestPassword)
	if err != nil || !needs2FA {
		t.Fatalf("LoginV2 (with 2FA): needs=%v err=%v", needs2FA, err)
	}
	// Before Verify2FA: vault is locked and a.devices must still be nil (SQLite not opened yet).
	if !reopened2.IsLocked() || reopened2.devices != nil {
		t.Fatal("v3 workspace opened before 2FA verification completed")
	}
	if _, err := reopened2.GetAccounts(); err == nil {
		t.Fatal("GetAccounts succeeded before Verify2FA")
	}
	if err := reopened2.Verify2FA(totpCode()); err != nil {
		t.Fatalf("Verify2FA: %v", err)
	}
	accs2, err := reopened2.GetAccounts()
	if err != nil {
		t.Fatalf("GetAccounts immediately after Verify2FA on v3: %v", err)
	}
	found2 := false
	for _, a := range accs2 {
		if a.Title == "v3-2fa-record|||Работа" {
			found2 = true
		}
	}
	if !found2 {
		t.Fatalf("v3 SQLite record missing after seamless Verify2FA: count=%d", len(accs2))
	}
}

func TestCSVImportFormatsDuplicatesConflictsAndSecurityBounds(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)
	if err := app.AddAccountDetails(AccountInput{
		Title:    "GitHub|||Работа",
		Login:    "octo@example.test",
		Password: "Same-Password!1",
	}); err != nil {
		t.Fatalf("seed existing account: %v", err)
	}

	extDir := t.TempDir()
	csvPath := filepath.Join(extDir, "bitwarden-export.csv")
	csvContent := "\xEF\xBB\xBFfolder,favorite,type,name,notes,login_uri,login_username,login_password,login_totp\n" +
		"Работа,1,login,GitHub,dup note,https://github.com,octo@example.test,Same-Password!1,\n" +
		"Работа,0,login,GitHub,conflict note,https://github.com,octo@example.test,Different-Pass!2,\n" +
		"Финансы,1,login,Bank App,account memo,https://bank.example.test,banker,Bank-Strong!99,JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n" +
		"Заметки,0,note,WiFi Note,not a login,,,,\n" +
		"Общие,0,login,Bad Scheme,,javascript:alert(1),xss,Safe-Pass!55,\n"
	if err := os.WriteFile(csvPath, []byte(csvContent), 0600); err != nil {
		t.Fatal(err)
	}

	origChooser := chooseCSVImportFile
	t.Cleanup(func() { chooseCSVImportFile = origChooser })
	chooseCSVImportFile = func(ctx context.Context) (string, error) { return csvPath, nil }

	preview, err := app.SelectAndPreviewCSVImport()
	if err != nil {
		t.Fatalf("SelectAndPreviewCSVImport: %v", err)
	}
	if preview.DetectedFormat != "Bitwarden CSV" {
		t.Fatalf("expected Bitwarden CSV, got %q", preview.DetectedFormat)
	}
	if preview.TotalRows != 4 || preview.SkippedRows != 1 || preview.DuplicateCount != 1 || preview.ConflictCount != 1 {
		t.Fatalf("unexpected preview stats: %+v", preview)
	}
	// Plaintext passwords must NEVER appear in preview JSON.
	previewJSON, _ := json.Marshal(preview)
	if bytes.Contains(previewJSON, []byte("Bank-Strong!99")) || bytes.Contains(previewJSON, []byte("Different-Pass!2")) {
		t.Fatal("plaintext password leaked into CSVImportPreview JSON")
	}
	if !preview.Records[0].Duplicate || !preview.Records[1].Conflict || !preview.Records[2].HasTOTP || preview.Records[3].URL != "" {
		t.Fatalf("unexpected row classification or URL sanitization: %+v", preview.Records)
	}

	// Cancel discards token cleanly.
	app.CancelCSVImport(preview.Token)
	if _, err := app.ConfirmCSVImport(preview.Token, []int{2}); !errors.Is(err, errCSVImportExpired) {
		t.Fatalf("expected expired error after cancel, got %v", err)
	}

	// Re-preview and commit rows 2 (Bank App) and 3 (Bad Scheme with stripped URL).
	preview2, err := app.SelectAndPreviewCSVImport()
	if err != nil {
		t.Fatalf("second SelectAndPreviewCSVImport: %v", err)
	}
	imported, err := app.ConfirmCSVImport(preview2.Token, []int{2, 3})
	if err != nil || imported != 2 {
		t.Fatalf("ConfirmCSVImport: imported=%d err=%v", imported, err)
	}

	// Verify persisted across reopen.
	app.Logout()
	reopened := passwordChangeApp(t, engine)
	if needs, err := reopened.LoginV2(migrationTestPassword); err != nil || needs {
		t.Fatalf("reopened LoginV2: needs=%v err=%v", needs, err)
	}
	accs, err := reopened.GetAccounts()
	if err != nil {
		t.Fatalf("reopened GetAccounts: %v", err)
	}
	var bank AccountSummary
	for _, a := range accs {
		if strings.HasPrefix(a.Title, "Bank App|||") {
			bank = a
		}
	}
	bankPw, err := reopened.GetAccountPassword(bank.ID)
	if err != nil || bank.ID == "" || bankPw != "Bank-Strong!99" || !bank.Favorite || !bank.HasTOTP || bank.URL != "https://bank.example.test" {
		t.Fatalf("imported Bank App did not persist cleanly: %+v pw=%q err=%v", bank, bankPw, err)
	}

	// Rejects CSV placed inside active vault directory.
	vaultDir, _ := activeVaultStorageDirectory()
	insidePath := filepath.Join(vaultDir, "inside.csv")
	if err := os.WriteFile(insidePath, []byte("name,url,username,password\nA,https://a.test,u,p\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(insidePath) })
	chooseCSVImportFile = func(ctx context.Context) (string, error) { return insidePath, nil }
	if _, err := reopened.SelectAndPreviewCSVImport(); err == nil {
		t.Fatal("CSV inside active vault directory was accepted")
	}
}

func TestParseBrowserCSVChromeAndFirefoxFormats(t *testing.T) {
	chrome := []byte("name,url,username,password,note\nGitLab,https://gitlab.com,alice,Pass!1,work\n")
	fmtName, rows, skipped, err := parseBrowserCSV(chrome)
	if err != nil || fmtName != "Chrome / Edge CSV" || len(rows) != 1 || skipped != 0 {
		t.Fatalf("chrome parse: fmt=%q rows=%d skipped=%d err=%v", fmtName, len(rows), skipped, err)
	}

	firefox := []byte("url,username,password,httpRealm,formActionOrigin\nhttps://www.reddit.com,bob,Pass!2,,https://www.reddit.com\n")
	fmtName, rows, skipped, err = parseBrowserCSV(firefox)
	if err != nil || fmtName != "Firefox CSV" || len(rows) != 1 || rows[0].Title != "reddit.com|||Общие" {
		t.Fatalf("firefox parse: fmt=%q rows=%+v skipped=%d err=%v", fmtName, rows, skipped, err)
	}
}
