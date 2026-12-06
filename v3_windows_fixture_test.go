package main

import (
	"encoding/json"
	"os"
	cryptov2 "password-saver/crypto/v2"
	"path/filepath"
	"testing"
)

// Test-only, explicit opt-in. The production EXE contains no fixture hook or
// credential. Refuse any populated directory and never touch normal AppData.
func TestNativeWindowsRCFixture(t *testing.T) {
	root := os.Getenv("PASSWORDSAVER_WINDOWS_RC_PROFILE")
	if root == "" {
		t.Skip("manual acceptance fixture only")
	}
	if !filepath.IsAbs(root) {
		t.Fatal("absolute empty LOCALAPPDATA required")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal("existing empty directory required")
	}
	role := os.Getenv("PASSWORDSAVER_WINDOWS_RC_ROLE")
	if role != "owner" && role != "recipient" && role != "shamir" {
		t.Fatal("select owner, recipient or shamir")
	}
	dir := filepath.Join(root, "PasswordSaver", "vaults", "default")
	deviceCheck(t, os.MkdirAll(dir, 0700))
	engine, err := cryptov2.NewEngine(cryptov2.Options{})
	deviceCheck(t, err)
	vault := &Vault{Accounts: []Account{}}
	password := "Synthetic-Windows-RC-Password-2026"
	if role == "recipient" {
		password = "Synthetic-Recipient-RC-Password-2026"
	} else {
		vault.Accounts = []Account{{ID: "windows-rc-01", Title: "Windows RC one|||Общие", Login: "one@example.test", Password: "Synthetic-entry-one"}, {ID: "windows-rc-02", Title: "Windows RC two|||Работа", Login: "two@example.test", Password: "Synthetic-entry-two"}}
	}
	if role == "owner" {
		vault.TwoFAEnabled = true
		vault.TwoFASecret = "JBSWY3DPEHPK3PXP"
	}
	plain, err := json.Marshal(vault)
	deviceCheck(t, err)
	defer clear(plain)
	container, err := engine.Encrypt(password, plain)
	deviceCheck(t, err)
	deviceCheck(t, writeFileAtomicNoReplace(filepath.Join(dir, dataFileV2), container))
	deviceCheck(t, writeFileAtomicNoReplace(filepath.Join(dir, dataFileV2)+".bak", container))
	deviceCheck(t, writeVaultSelector(filepath.Join(dir, vaultSelectorFile), vaultSelectorRecord{Format: "passwordsaver-vault-selector", Version: 1, Mode: selectorActiveV2, NativeV2: true, ActivatedV2SHA256: digestHex(container)}))
}
