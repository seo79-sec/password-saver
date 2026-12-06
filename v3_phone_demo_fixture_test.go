package main

import (
	"os"
	"path/filepath"
	"testing"

	cryptov2 "password-saver/crypto/v2"
)

// Explicit opt-in fixture for a real Windows/Android demo. Refuses existing profiles.
func TestNativePhoneDemoFixture(t *testing.T) {
	root := os.Getenv("PASSWORDSAVER_NATIVE_DEMO_DIR")
	if root == "" {
		t.Skip("manual demo fixture only")
	}
	if !filepath.IsAbs(root) {
		t.Fatal("absolute empty profile required")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal("profile must be an existing empty directory")
	}
	directory := filepath.Join(root, "PasswordSaver", "vaults", "default")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(directory)
	engine, err := cryptov2.NewEngine(cryptov2.Options{})
	if err != nil {
		t.Fatal(err)
	}
	vault := &Vault{Accounts: []Account{{ID: "10000000000000000000000000000001", Title: "QR demo · synthetic one", Login: "one@example.test", Password: "Synthetic-entry-one"}, {ID: "10000000000000000000000000000002", Title: "QR demo · synthetic two", Login: "two@example.test", Password: "Synthetic-entry-two"}}}
	if err := SaveV2Vault(dataFileV2, engine, "Synthetic-QR-Demo-Password-2026", vault); err != nil {
		t.Fatal(err)
	}
	if err := writeVaultSelector(vaultSelectorFile, vaultSelectorRecord{Format: "passwordsaver-vault-selector", Version: 1, Mode: selectorActiveV2, NativeV2: true, ActivatedV2SHA256: digestHex(readPasswordChangeTestFile(t, dataFileV2))}); err != nil {
		t.Fatal(err)
	}
}
