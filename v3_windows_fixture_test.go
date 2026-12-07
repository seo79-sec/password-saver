package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/syncrelay"
	"path/filepath"
	"testing"
	"time"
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

// Test-only, explicit opt-in fixture preparing an isolated synthetic disconnected
// recipient profile, paired with a synthetic owner against a live local private-relay
// process, plus a signed reconnect checkpoint file for native Wails UI verification.
func TestNativeWindowsReconnectFixture(t *testing.T) {
	root := os.Getenv("PASSWORDSAVER_WINDOWS_RECONNECT_FIXTURE")
	if root == "" {
		t.Skip("manual native reconnect fixture only")
	}
	relayURL := os.Getenv("PASSWORDSAVER_WINDOWS_RECONNECT_RELAY_URL")
	caPath := os.Getenv("PASSWORDSAVER_WINDOWS_RECONNECT_CA_PATH")
	relayDB := os.Getenv("PASSWORDSAVER_WINDOWS_RECONNECT_RELAY_DB")
	if !filepath.IsAbs(root) || relayURL == "" || caPath == "" || relayDB == "" {
		t.Fatal("missing required native reconnect fixture env vars")
	}
	caBytes, err := os.ReadFile(caPath)
	deviceCheck(t, err)
	caPEM := string(caBytes)

	// Wait until the live private-relay process responds to TLS handshake.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		t.Fatal("invalid CA PEM")
	}
	probeClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}},
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, reqErr := probeClient.Get(relayURL + "/v1/envelopes")
		if reqErr == nil {
			resp.Body.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	const nativePass = "Synthetic-Reconnect-Native-2026"
	engine, err := cryptov2.NewEngine(cryptov2.Options{})
	deviceCheck(t, err)

	makeProfile := func(sub string, accounts []Account) (*App, string) {
		dir := filepath.Join(root, sub, "PasswordSaver", "vaults", "default")
		deviceCheck(t, os.MkdirAll(dir, 0700))
		vault := &Vault{Accounts: accounts}
		plain, err := json.Marshal(vault)
		deviceCheck(t, err)
		defer clear(plain)
		container, err := engine.Encrypt(nativePass, plain)
		deviceCheck(t, err)
		deviceCheck(t, writeFileAtomicNoReplace(filepath.Join(dir, dataFileV2), container))
		deviceCheck(t, writeFileAtomicNoReplace(filepath.Join(dir, dataFileV2)+".bak", container))
		deviceCheck(t, writeVaultSelector(filepath.Join(dir, vaultSelectorFile), vaultSelectorRecord{
			Format: "passwordsaver-vault-selector", Version: 1, Mode: selectorActiveV2, NativeV2: true, ActivatedV2SHA256: digestHex(container),
		}))
		restore := setStorageDirectoryOverrideForTest(dir)
		app := passwordChangeApp(t, engine)
		deviceCheck(t, app.unlockActiveV2ForBackend(nativePass, "", engine))
		restore()
		app.idleTimeout = 0
		return app, dir
	}

	owner, ownerDir := makeProfile("owner-localappdata", []Account{
		{ID: "native-rc-01", Title: "Native Base Entry|||Общие", Login: "base@example.test", Password: "Synthetic-native-base-1"},
	})
	recipient, recipientDir := makeProfile("recipient-localappdata", []Account{})
	defer func() { owner.Logout(); recipient.Logout() }()

	restoreOwner := setStorageDirectoryOverrideForTest(ownerDir)
	p, err := owner.PrepareV3Devices(nativePass, "")
	deviceCheck(t, err)
	deviceCheck(t, owner.ConfirmV3Devices(p.Token, nativePass, ""))
	ownerStatus, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	restoreOwner()

	oldOpen, oldSave := deviceOpenFile, deviceSaveFile
	defer func() { deviceOpenFile, deviceSaveFile = oldOpen, oldSave }()
	reqPath := filepath.Join(root, "request.cbor")
	ansPath := filepath.Join(root, "answer.cbor")
	cpPath := filepath.Join(root, "checkpoint.cbor")

	restoreRec := setStorageDirectoryOverrideForTest(recipientDir)
	fp, err := recipient.BeginV3DeviceRequest(nativePass, "", ownerStatus.Fingerprint)
	deviceCheck(t, err)
	deviceSaveFile = func(context.Context, string) (string, error) { return reqPath, nil }
	_, err = recipient.SaveV3DeviceRequest()
	deviceCheck(t, err)
	restoreRec()

	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceOpenFile = func(context.Context) (string, error) { return reqPath, nil }
	_, err = owner.ReviewV3DeviceRequest()
	deviceCheck(t, err)
	deviceSaveFile = func(context.Context, string) (string, error) { return ansPath, nil }
	_, err = owner.IssueV3DeviceAnswer(nativePass, "", fp)
	deviceCheck(t, err)
	restoreOwner()

	restoreRec = setStorageDirectoryOverrideForTest(recipientDir)
	deviceOpenFile = func(context.Context) (string, error) { return ansPath, nil }
	deviceCheck(t, recipient.AcceptV3DeviceAnswer(nativePass, "", ownerStatus.Fingerprint))
	restoreRec()

	rawOwner := bytes.Repeat([]byte{0x71}, 32)
	rawRecipient := bytes.Repeat([]byte{0x72}, 32)
	ownerTok := base64.RawURLEncoding.EncodeToString(rawOwner)
	recTok := base64.RawURLEncoding.EncodeToString(rawRecipient)

	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.ConfigureV3Relay(nativePass, "", relayURL, ownerTok, caPEM))
	ownerStatus, err = owner.GetDevicesStatus()
	deviceCheck(t, err)
	restoreOwner()

	restoreRec = setStorageDirectoryOverrideForTest(recipientDir)
	deviceCheck(t, recipient.ConfigureV3Relay(nativePass, "", relayURL, recTok, caPEM))
	recStatus, err := recipient.GetDevicesStatus()
	deviceCheck(t, err)
	restoreRec()

	relay, err := syncrelay.OpenDurable(relayDB)
	deviceCheck(t, err)
	deviceCheck(t, relay.Grant(t.Context(), ownerStatus.DeviceID, rawOwner, true))
	deviceCheck(t, relay.Grant(t.Context(), recStatus.DeviceID, rawRecipient, false))
	deviceCheck(t, relay.Close())

	// Queue 1 local entry on recipient and disconnect.
	restoreRec = setStorageDirectoryOverrideForTest(recipientDir)
	deviceCheck(t, recipient.AddAccount("Native Offline Entry|||Работа", "offline@example.test", "Synthetic-native-offline-2"))
	deviceCheck(t, recipient.DisconnectV3Exchange(recipient.devices.authID))
	restoreRec()

	// Owner adds 1 remote entry, syncs with live private-relay, and exports signed checkpoint.
	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.AddAccount("Native Remote Entry|||Общие", "remote@example.test", "Synthetic-native-remote-3"))
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	deviceSaveFile = func(context.Context, string) (string, error) { return cpPath, nil }
	_, err = owner.ExportV3ReconnectCheckpoint(owner.devices.authID, nativePass, "")
	deviceCheck(t, err)
	restoreOwner()
}
