package main

import (
	"strings"
	"testing"

	"github.com/pquerna/otp/totp"
)

func TestAccountDetailsCRUDHistoryFavoriteAndTOTP(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)
	const sampleSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

	// Add rich account with otpauth:// URI, URL, notes, and favorite=true.
	err := app.AddAccountDetails(AccountInput{
		Title:      "GitHub|||Работа",
		Login:      "dev@example.test",
		Password:   "Synthetic-Initial!1",
		URL:        "https://github.com/settings",
		Notes:      "Линия 1\nЛиния 2",
		Favorite:   true,
		TOTPSecret: "otpauth://totp/GitHub:dev@example.test?secret=" + sampleSecret + "&issuer=GitHub",
	})
	if err != nil {
		t.Fatalf("AddAccountDetails: %v", err)
	}

	accounts, err := app.GetAccounts()
	if err != nil {
		t.Fatalf("GetAccounts: %v", err)
	}
	var created AccountSummary
	for _, a := range accounts {
		if a.Title == "GitHub|||Работа" {
			created = a
		}
	}
	if created.ID == "" {
		t.Fatal("created account not found")
	}
	if created.URL != "https://github.com/settings" || created.Notes != "Линия 1\nЛиния 2" || !created.Favorite || !created.HasTOTP {
		t.Fatalf("unexpected created account fields: %+v", created)
	}
	pw, err := app.GetAccountPassword(created.ID)
	if err != nil || pw != "Synthetic-Initial!1" {
		t.Fatalf("GetAccountPassword: pw=%q err=%v", pw, err)
	}

	// Live TOTP code generation matches the stored secret.
	codeInfo, err := app.GetAccountTOTPCode(created.ID)
	if err != nil {
		t.Fatalf("GetAccountTOTPCode: %v", err)
	}
	if len(codeInfo.Code) != 6 || codeInfo.Period != 30 || codeInfo.Remaining < 1 || codeInfo.Remaining > 30 {
		t.Fatalf("unexpected TOTP code info: %+v", codeInfo)
	}
	if !totp.Validate(codeInfo.Code, sampleSecret) {
		t.Fatalf("generated TOTP code %q did not validate against secret", codeInfo.Code)
	}

	// Update password 6 times to verify history keeps latest 5 previous passwords in reverse order.
	for i := 1; i <= 6; i++ {
		nextPass := "Synthetic-Rotated!" + string(rune('0'+i))
		if err := app.UpdateAccountDetails(created.ID, AccountInput{
			Title:      created.Title,
			Login:      created.Login,
			Password:   nextPass,
			URL:        "github.com",
			Notes:      "Обновлённая заметка",
			Favorite:   true,
			TOTPSecret: "jbsw y3dp ehpk 3pxp jbsw y3dp ehpk 3pxp",
		}, ""); err != nil {
			t.Fatalf("UpdateAccountDetails #%d: %v", i, err)
		}
	}

	// Toggle favorite off and persist across reopen.
	if err := app.ToggleAccountFavorite(created.ID, ""); err != nil {
		t.Fatalf("ToggleAccountFavorite: %v", err)
	}
	app.Logout()

	reopened := passwordChangeApp(t, engine)
	if needs, err := reopened.LoginV2(migrationTestPassword); err != nil || needs {
		t.Fatalf("reopened LoginV2: needs=%v err=%v", needs, err)
	}
	reopenedAccs, err := reopened.GetAccounts()
	if err != nil {
		t.Fatalf("reopened GetAccounts: %v", err)
	}
	var got AccountSummary
	for _, a := range reopenedAccs {
		if a.ID == created.ID {
			got = a
		}
	}
	if got.Favorite {
		t.Fatal("Favorite toggle did not persist")
	}
	if got.URL != "github.com" || got.Notes != "Обновлённая заметка" || !got.HasTOTP {
		t.Fatalf("unexpected reopened account: %+v", got)
	}
	if len(got.PasswordHistory) != maxPasswordHistoryLen {
		t.Fatalf("expected %d password history items, got %d", maxPasswordHistoryLen, len(got.PasswordHistory))
	}
	hist0, err := reopened.GetAccountHistoryPassword(got.ID, 0)
	if err != nil {
		t.Fatalf("GetAccountHistoryPassword(0): %v", err)
	}
	hist4, err := reopened.GetAccountHistoryPassword(got.ID, 4)
	if err != nil {
		t.Fatalf("GetAccountHistoryPassword(4): %v", err)
	}
	if hist0 != "Synthetic-Rotated!5" || hist4 != "Synthetic-Rotated!1" {
		t.Fatalf("unexpected password history order: [0]=%q [4]=%q", hist0, hist4)
	}
	// Editing with KeepExistingTOTP preserves TOTP without exposing raw secret to WebView.
	editData, err := reopened.GetAccountForEdit(got.ID)
	if err != nil || !editData.HasTOTP || editData.Password != "Synthetic-Rotated!6" {
		t.Fatalf("GetAccountForEdit: %+v err=%v", editData, err)
	}
	if err := reopened.UpdateAccountDetails(got.ID, AccountInput{
		Title:            editData.Title,
		Login:            editData.Login,
		Password:         editData.Password,
		URL:              editData.URL,
		Notes:            "Заметка после KeepExistingTOTP",
		Favorite:         false,
		KeepExistingTOTP: true,
	}, ""); err != nil {
		t.Fatalf("UpdateAccountDetails KeepExistingTOTP: %v", err)
	}
	if codeAfter, err := reopened.GetAccountTOTPCode(got.ID); err != nil || !totp.Validate(codeAfter.Code, sampleSecret) {
		t.Fatalf("TOTP lost after KeepExistingTOTP edit: %+v err=%v", codeAfter, err)
	}
}

func TestAccountInputSanitizationRejectsUnsafeSchemesAndInvalidTOTP(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	badURLs := []string{
		"javascript:alert(1)",
		"JAVASCRIPT:void(0)",
		"data:text/html,<script>",
		"file:///C:/Windows/win.ini",
		"ftp://example.com/file",
		"https://example.com\nEvil: 1",
		strings.Repeat("a", maxAccountURLRunes+1),
	}
	for _, u := range badURLs {
		if err := app.AddAccountDetails(AccountInput{
			Title: "Test|||Общие", Login: "u", Password: "p", URL: u,
		}); err == nil {
			t.Fatalf("unsafe URL %q was accepted", u)
		}
	}

	if err := app.AddAccountDetails(AccountInput{
		Title: "Test|||Общие", Login: "u", Password: "p", Notes: "ok\x00bad",
	}); err == nil {
		t.Fatal("NUL byte in notes was accepted")
	}

	badTOTPs := []string{
		"not-base32!!!",
		"AAAA", // too short (< 80 bits)
		"otpauth://hotp/Test:u?secret=JBSWY3DPEHPK3PXP&counter=1",
		"otpauth://totp/broken",
	}
	for _, secret := range badTOTPs {
		if err := app.AddAccountDetails(AccountInput{
			Title: "Test|||Общие", Login: "u", Password: "p", TOTPSecret: secret,
		}); err == nil {
			t.Fatalf("invalid TOTP secret %q was accepted", secret)
		}
	}
}

func TestGeneratePassphrasePropertiesAndWordlistUniqueness(t *testing.T) {
	if len(passphraseWordlist) != 256 {
		t.Fatalf("expected 256 words in passphraseWordlist, got %d", len(passphraseWordlist))
	}
	seen := make(map[string]struct{}, len(passphraseWordlist))
	for _, w := range passphraseWordlist {
		if _, dup := seen[w]; dup {
			t.Fatalf("duplicate word in passphraseWordlist: %q", w)
		}
		seen[w] = struct{}{}
	}

	app := NewApp()
	p1, err := app.GeneratePassphrase(5, "-", true)
	if err != nil {
		t.Fatalf("GeneratePassphrase(5, -, true): %v", err)
	}
	parts := strings.Split(p1, "-")
	if len(parts) != 6 { // 5 words + 1 number
		t.Fatalf("expected 6 hyphen-separated parts, got %q", p1)
	}
	p2, err := app.GeneratePassphrase(4, ".", false)
	if err != nil {
		t.Fatalf("GeneratePassphrase(4, ., false): %v", err)
	}
	if len(strings.Split(p2, ".")) != 4 {
		t.Fatalf("expected 4 dot-separated words, got %q", p2)
	}
	if p1 == p2 {
		t.Fatal("generated identical passphrases")
	}
}
