package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/syncrelay"
)

func newDeviceProfile(t *testing.T, accounts []Account) (*App, string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")
	deviceCheck(t, os.MkdirAll(dir, 0700))
	engine, err := cryptov2.NewEngine(cryptov2.Options{})
	deviceCheck(t, err)
	v := &Vault{Accounts: accounts}
	if v.Accounts == nil {
		v.Accounts = []Account{}
	}
	const pass = "Synthetic-Transport-Test-2026!"
	path := filepath.Join(dir, dataFileV2)
	deviceCheck(t, SaveV2Vault(path, engine, pass, v))
	raw, err := readV2File(path)
	deviceCheck(t, err)
	deviceCheck(t, writeFileAtomicNoReplace(path+".bak", raw))
	deviceCheck(t, writeVaultSelector(filepath.Join(dir, vaultSelectorFile), vaultSelectorRecord{
		Format:            "passwordsaver-vault-selector",
		Version:           1,
		Mode:              selectorActiveV2,
		NativeV2:          true,
		ActivatedV2SHA256: digestHex(raw),
	}))
	restore := setStorageDirectoryOverrideForTest(dir)
	app := passwordChangeApp(t, engine)
	deviceCheck(t, app.unlockActiveV2ForBackend(pass, "", engine))
	restore()
	app.idleTimeout = 0
	return app, dir, pass
}

func setTestManagedRelayConfig(t *testing.T, origin, caPEM string) {
	t.Helper()
	oldURL, oldCA := managedRelayURL, managedRelayCAPEMBase64
	t.Cleanup(func() {
		managedRelayURL = oldURL
		managedRelayCAPEMBase64 = oldCA
	})
	managedRelayURL = origin
	if caPEM != "" {
		managedRelayCAPEMBase64 = base64.StdEncoding.EncodeToString([]byte(caPEM))
	} else {
		managedRelayCAPEMBase64 = ""
	}
}

func startTestManagedHTTPS(t *testing.T, opts syncrelay.ManagedOptions) (*syncrelay.ManagedRelay, *httptest.Server, string) {
	t.Helper()
	relay, err := syncrelay.OpenManaged(filepath.Join(t.TempDir(), "managed.sqlite"), opts)
	deviceCheck(t, err)
	srv := httptest.NewUnstartedServer(relay)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	t.Cleanup(func() {
		srv.Close()
		relay.Close()
	})
	return relay, srv, caPEM
}

func TestDevicesManagedPairingAndBidirectionalExchange(t *testing.T) {
	_, srv, caPEM := startTestManagedHTTPS(t, syncrelay.ManagedOptions{MaxSpaces: 2, PairingTTL: 10 * time.Minute})
	setTestManagedRelayConfig(t, srv.URL, caPEM)

	owner, ownerDir, ownerPass := newDeviceProfile(t, []Account{
		{ID: "m-1", Title: "Managed Base|||Общие", Login: "base@example.test", Password: "Synthetic-managed-base-1"},
	})
	rec, recDir, recPass := newDeviceProfile(t, nil)
	defer func() { owner.Logout(); rec.Logout() }()

	// Owner prepares v3 workspace and creates a one-time managed pairing code.
	restoreOwner := setStorageDirectoryOverrideForTest(ownerDir)
	st0, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if !st0.ManagedRelayAvailable || st0.TransportMode != "managed" {
		t.Fatalf("expected managed relay available & default when configured: %+v", st0)
	}
	prev, err := owner.PrepareV3Devices(ownerPass, "")
	deviceCheck(t, err)
	deviceCheck(t, owner.ConfirmV3Devices(prev.Token, ownerPass, ""))
	slot, err := owner.StartManagedV3Pairing(ownerPass, "")
	deviceCheck(t, err)
	if slot.Code == "" || slot.State != "open" {
		t.Fatalf("unexpected pairing slot: %+v", slot)
	}
	ownerStatus, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	restoreOwner()

	// Recipient enters code, cryptographically verifies invitation, submits signed request.
	restoreRec := setStorageDirectoryOverrideForTest(recDir)
	verifiedFP, err := rec.LookupManagedV3Pairing(slot.Code)
	deviceCheck(t, err)
	if verifiedFP != ownerStatus.Fingerprint {
		t.Fatalf("owner fingerprint mismatch: %s != %s", verifiedFP, ownerStatus.Fingerprint)
	}
	reqFP, err := rec.SubmitManagedV3PairingRequest(recPass, "", slot.Code, verifiedFP)
	deviceCheck(t, err)
	if len(reqFP) != 64 {
		t.Fatalf("unexpected request fingerprint: %q", reqFP)
	}
	// Claim before owner approval must fail!
	if err := rec.ClaimManagedV3Pairing(recPass, "", verifiedFP); !errors.Is(err, syncrelay.ErrPairingNotApproved) {
		t.Fatalf("expected ErrPairingNotApproved before owner confirmation, got %v", err)
	}
	restoreRec()

	// Owner checks request, verifies SHA-256, approves -> auto-configured without manual URL/token/CA.
	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	checked, err := owner.CheckManagedV3Pairing()
	deviceCheck(t, err)
	if checked.State != "requested" || checked.RequestFingerprint != reqFP {
		t.Fatalf("CheckManagedV3Pairing mismatch: %+v want %s", checked, reqFP)
	}
	deviceCheck(t, owner.ApproveManagedV3Pairing(ownerPass, "", reqFP))
	ownerStatus, err = owner.GetDevicesStatus()
	deviceCheck(t, err)
	if ownerStatus.State != "ready" || ownerStatus.TransportMode != "managed" || ownerStatus.RelayURL != srv.URL || ownerStatus.Enabled {
		t.Fatalf("owner not cleanly bound to managed relay: %+v", ownerStatus)
	}
	restoreOwner()

	// Recipient claims answer + single-use bearer token -> auto-configured.
	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	deviceCheck(t, rec.ClaimManagedV3Pairing(recPass, "", verifiedFP))
	recStatus, err := rec.GetDevicesStatus()
	deviceCheck(t, err)
	if recStatus.State != "ready" || recStatus.TransportMode != "managed" || recStatus.RelayURL != srv.URL || recStatus.Enabled {
		t.Fatalf("recipient not cleanly bound to managed relay: %+v", recStatus)
	}
	restoreRec()

	// Bidirectional sync on managed server.
	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.AddAccount("From Owner|||Работа", "owner@example.test", "Synthetic-owner-2"))
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	ownerStatus, err = owner.GetDevicesStatus()
	deviceCheck(t, err)
	if ownerStatus.Queue != 0 || ownerStatus.Cursor != 1 || ownerStatus.LastSyncAt == 0 {
		t.Fatalf("owner sync status unexpected: %+v", ownerStatus)
	}
	restoreOwner()

	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	deviceCheck(t, rec.AddAccount("From Recipient|||Общие", "rec@example.test", "Synthetic-rec-3"))
	deviceCheck(t, rec.SetV3ExchangeEnabled(rec.devices.authID, true))
	deviceCheck(t, rec.RunV3Exchange(rec.devices.authID))
	deviceCheck(t, rec.RunV3Exchange(rec.devices.authID))
	recAccounts, err := rec.GetAccounts()
	deviceCheck(t, err)
	if len(recAccounts) != 3 {
		t.Fatalf("recipient expected 3 accounts after bidirectional sync, got %d", len(recAccounts))
	}
	restoreRec()

	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	ownerAccounts, err := owner.GetAccounts()
	deviceCheck(t, err)
	if len(ownerAccounts) != 3 {
		t.Fatalf("owner expected 3 accounts after bidirectional sync, got %d", len(ownerAccounts))
	}
	restoreOwner()
}

func TestDevicesManagedPairingInvalidExpiredCancelAndDefaultBuild(t *testing.T) {
	// Default unconfigured build must NOT expose managed mode.
	setTestManagedRelayConfig(t, "", "")
	app, dir, pass := newDeviceProfile(t, []Account{{ID: "d-1", Title: "Default", Login: "u", Password: "Synthetic-pass-1"}})
	defer app.Logout()
	restore := setStorageDirectoryOverrideForTest(dir)
	st, err := app.GetDevicesStatus()
	deviceCheck(t, err)
	if st.ManagedRelayAvailable || st.TransportMode != "private" {
		t.Fatalf("unconfigured build must keep managed disabled: %+v", st)
	}
	if err := app.SelectV3TransportMode("managed"); err == nil {
		t.Fatal("selecting managed mode must fail when not built in")
	}
	restore()

	// Test invalid code, cancel, and expiry on a live managed server.
	var mu sync.Mutex
	now := time.Now()
	_, srv, caPEM := startTestManagedHTTPS(t, syncrelay.ManagedOptions{
		MaxSpaces:  2,
		PairingTTL: 10 * time.Minute,
		Now:        func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
	})
	setTestManagedRelayConfig(t, srv.URL, caPEM)

	restore = setStorageDirectoryOverrideForTest(dir)
	prev, err := app.PrepareV3Devices(pass, "")
	deviceCheck(t, err)
	deviceCheck(t, app.ConfirmV3Devices(prev.Token, pass, ""))
	slot1, err := app.StartManagedV3Pairing(pass, "")
	deviceCheck(t, err)
	deviceCheck(t, app.CancelManagedV3Pairing())
	restore()

	rec, recDir, _ := newDeviceProfile(t, nil)
	defer rec.Logout()
	restoreRec := setStorageDirectoryOverrideForTest(recDir)
	if _, err := rec.LookupManagedV3Pairing("AAAA-BBBB-CCCC"); !errors.Is(err, syncrelay.ErrPairingNotFound) {
		t.Fatalf("expected ErrPairingNotFound for unknown code, got %v", err)
	}
	if _, err := rec.LookupManagedV3Pairing(slot1.Code); !errors.Is(err, syncrelay.ErrPairingUsed) {
		t.Fatalf("expected ErrPairingUsed for cancelled code, got %v", err)
	}
	restoreRec()

	restore = setStorageDirectoryOverrideForTest(dir)
	slot2, err := app.StartManagedV3Pairing(pass, "")
	deviceCheck(t, err)
	restore()

	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	mu.Lock()
	now = now.Add(15 * time.Minute)
	mu.Unlock()
	if _, err := rec.LookupManagedV3Pairing(slot2.Code); !errors.Is(err, syncrelay.ErrPairingExpired) {
		t.Fatalf("expected ErrPairingExpired for expired code, got %v", err)
	}
	restoreRec()
}

func TestDevicesPrivateProbeAndRelayFolderCyrillicSpaces(t *testing.T) {
	relayDir := filepath.Join(t.TempDir(), "Папка реле тест 1")
	deviceCheck(t, os.MkdirAll(relayDir, 0700))
	relay, err := syncrelay.OpenDurable(filepath.Join(relayDir, "relay.sqlite"))
	deviceCheck(t, err)
	srv := httptest.NewUnstartedServer(relay)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer func() { srv.Close(); relay.Close() }()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	deviceCheck(t, os.WriteFile(filepath.Join(relayDir, "tls.crt"), []byte(caPEM), 0600))

	rawTok := bytes.Repeat([]byte{0x44}, 32)
	validTok := base64.RawURLEncoding.EncodeToString(rawTok)
	wrongTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x99}, 32))
	deviceCheck(t, relay.Grant(t.Context(), "11111111111111111111111111111111", rawTok, true))

	// Find an unused local port for the unreachable probe case.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	deviceCheck(t, err)
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	app, appDir, _ := newDeviceProfile(t, []Account{{ID: "p-1", Title: "Probe", Login: "u", Password: "Synthetic-probe-1"}})
	defer app.Logout()
	restore := setStorageDirectoryOverrideForTest(appDir)
	defer restore()

	// 1. Invalid URL
	r, err := app.ProbeV3RelayConnection("http://127.0.0.1:8443", validTok, caPEM)
	deviceCheck(t, err)
	if r.OK || r.Category != "invalid-url" {
		t.Fatalf("expected invalid-url probe result, got %+v", r)
	}
	// 2. Unreachable server
	r, err = app.ProbeV3RelayConnection("https://"+closedAddr, validTok, caPEM)
	deviceCheck(t, err)
	if r.OK || r.Category != "unreachable" {
		t.Fatalf("expected unreachable probe result, got %+v", r)
	}
	// 3. TLS error (empty CA / untrusted self-signed cert)
	r, err = app.ProbeV3RelayConnection(srv.URL, validTok, "")
	deviceCheck(t, err)
	if r.OK || r.Category != "tls-error" {
		t.Fatalf("expected tls-error probe result, got %+v", r)
	}
	// 4. Unauthorized (foreign token)
	r, err = app.ProbeV3RelayConnection(srv.URL, wrongTok, caPEM)
	deviceCheck(t, err)
	if r.OK || r.Category != "unauthorized" {
		t.Fatalf("expected unauthorized probe result, got %+v", r)
	}
	// 5. Valid probe succeeds without pushing any envelopes!
	r, err = app.ProbeV3RelayConnection(srv.URL, validTok, caPEM)
	deviceCheck(t, err)
	if !r.OK || r.Category != "ok" {
		t.Fatalf("expected ok probe result, got %+v", r)
	}

	// Relay folder selection & opening with spaces and Cyrillic.
	oldPicker, oldOpener := deviceOpenRelayDirectory, storageFolderOpener
	defer func() { deviceOpenRelayDirectory, storageFolderOpener = oldPicker, oldOpener }()

	// Random empty folder without relay files must be rejected.
	emptyDir := filepath.Join(t.TempDir(), "Случайная пустая папка")
	deviceCheck(t, os.MkdirAll(emptyDir, 0700))
	deviceOpenRelayDirectory = func(context.Context) (string, error) { return emptyDir, nil }
	if _, err := app.SelectV3RelayFolder(); err == nil {
		t.Fatal("expected rejection of random empty folder")
	}

	// Real relay folder with Cyrillic & spaces is accepted and opened verbatim.
	deviceOpenRelayDirectory = func(context.Context) (string, error) { return relayDir, nil }
	selected, err := app.SelectV3RelayFolder()
	deviceCheck(t, err)
	if selected != relayDir {
		t.Fatalf("selected relay dir mismatch: %q != %q", selected, relayDir)
	}
	openedPath := ""
	storageFolderOpener = func(path string) error { openedPath = path; return nil }
	deviceCheck(t, app.OpenV3RelayFolder())
	if openedPath != relayDir {
		t.Fatalf("opened relay dir mismatch: %q != %q", openedPath, relayDir)
	}

	// Remote host check: non-local IP is classified as remote.
	if isLocalRelayHost("https://198.51.100.10:8443") {
		t.Fatal("198.51.100.10 must not be classified as local host")
	}
	if !isLocalRelayHost("https://127.0.0.1:8443") || !isLocalRelayHost("https://localhost:8443") {
		t.Fatal("localhost / 127.0.0.1 must be classified as local host")
	}
}

func TestDevicesTransportModeSwitchPreservesQueueNoResendAndRollback(t *testing.T) {
	// Start Private Relay #1 and Managed Relay #2.
	privRelay, err := syncrelay.OpenDurable(filepath.Join(t.TempDir(), "priv.sqlite"))
	deviceCheck(t, err)
	privSrv := httptest.NewUnstartedServer(privRelay)
	privSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	privSrv.StartTLS()
	defer func() { privSrv.Close(); privRelay.Close() }()
	privCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: privSrv.Certificate().Raw}))

	_, managedSrv, managedCA := startTestManagedHTTPS(t, syncrelay.ManagedOptions{MaxSpaces: 2})
	setTestManagedRelayConfig(t, managedSrv.URL, managedCA)

	owner, ownerDir, ownerPass := newDeviceProfile(t, []Account{
		{ID: "sw-1", Title: "Initial Record|||Общие", Login: "init@example.test", Password: "Synthetic-init-1"},
	})
	rec, recDir, recPass := newDeviceProfile(t, nil)
	defer func() { owner.Logout(); rec.Logout() }()

	// Pair & configure both on Private Relay #1.
	oldOpen, oldSave := deviceOpenFile, deviceSaveFile
	defer func() { deviceOpenFile, deviceSaveFile = oldOpen, oldSave }()
	reqPath := filepath.Join(t.TempDir(), "req.cbor")
	ansPath := filepath.Join(t.TempDir(), "ans.cbor")

	restoreOwner := setStorageDirectoryOverrideForTest(ownerDir)
	prev, err := owner.PrepareV3Devices(ownerPass, "")
	deviceCheck(t, err)
	deviceCheck(t, owner.ConfirmV3Devices(prev.Token, ownerPass, ""))
	ownerFP := owner.devices.config.Fingerprint
	restoreOwner()

	restoreRec := setStorageDirectoryOverrideForTest(recDir)
	reqFP, err := rec.BeginV3DeviceRequest(recPass, "", encodeHex32(ownerFP))
	deviceCheck(t, err)
	deviceSaveFile = func(context.Context, string) (string, error) { return reqPath, nil }
	_, err = rec.SaveV3DeviceRequest()
	deviceCheck(t, err)
	restoreRec()

	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceOpenFile = func(context.Context) (string, error) { return reqPath, nil }
	_, err = owner.ReviewV3DeviceRequest()
	deviceCheck(t, err)
	deviceSaveFile = func(context.Context, string) (string, error) { return ansPath, nil }
	_, err = owner.IssueV3DeviceAnswer(ownerPass, "", reqFP)
	deviceCheck(t, err)
	restoreOwner()

	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	deviceOpenFile = func(context.Context) (string, error) { return ansPath, nil }
	deviceCheck(t, rec.AcceptV3DeviceAnswer(recPass, "", encodeHex32(ownerFP)))
	restoreRec()

	rawOwnerTok := make([]byte, 32)
	rawRecTok := make([]byte, 32)
	_, _ = rand.Read(rawOwnerTok)
	_, _ = rand.Read(rawRecTok)
	ownerTok := base64.RawURLEncoding.EncodeToString(rawOwnerTok)
	recTok := base64.RawURLEncoding.EncodeToString(rawRecTok)

	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.ConfigureV3Relay(ownerPass, "", privSrv.URL, ownerTok, privCA))
	oSt, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	restoreOwner()

	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	deviceCheck(t, rec.ConfigureV3Relay(recPass, "", privSrv.URL, recTok, privCA))
	rSt, err := rec.GetDevicesStatus()
	deviceCheck(t, err)
	restoreRec()

	deviceCheck(t, privRelay.Grant(t.Context(), oSt.DeviceID, rawOwnerTok, true))
	deviceCheck(t, privRelay.Grant(t.Context(), rSt.DeviceID, rawRecTok, false))

	// Sync Entry #1 on Private Relay #1 so both have it and Owner SentSequence = 1.
	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.AddAccount("Sent On Private|||Общие", "sent@example.test", "Synthetic-sent-1"))
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	restoreOwner()

	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	deviceCheck(t, rec.SetV3ExchangeEnabled(rec.devices.authID, true))
	deviceCheck(t, rec.RunV3Exchange(rec.devices.authID))
	restoreRec()

	// Owner queues Entry #2 locally (unsent queue = 1).
	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.AddAccount("Queued Across Switch|||Работа", "queued@example.test", "Synthetic-queued-2"))

	// Failed switch (wrong token / bad TLS) MUST NOT mutate previous confirmed state or queue!
	wrongTok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xaa}, 32))
	if _, err := owner.SwitchV3TransportMode(ownerPass, "", "private", privSrv.URL, wrongTok, privCA); err == nil {
		t.Fatal("switch with foreign token must fail")
	}
	if _, err := owner.SwitchV3TransportMode(ownerPass, "", "private", managedSrv.URL, wrongTok, ""); err == nil {
		t.Fatal("switch with untrusted TLS must fail")
	}
	beforeSwitch, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if beforeSwitch.RelayURL != privSrv.URL || beforeSwitch.Cursor != 1 || beforeSwitch.Queue != 1 || beforeSwitch.TransportMode != "private" {
		t.Fatalf("failed switch mutated state: %+v", beforeSwitch)
	}

	// Switch Owner from Private Relay #1 -> Managed Relay #2.
	swRes, err := owner.SwitchV3TransportMode(ownerPass, "", "managed", "", "", "")
	deviceCheck(t, err)
	if swRes.TransportMode != "managed" || swRes.RelayURL != managedSrv.URL || swRes.Queue != 1 || swRes.PeerToken == "" {
		t.Fatalf("unexpected switch result: %+v", swRes)
	}
	afterSwitch, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if afterSwitch.Enabled || afterSwitch.Queue != 1 || afterSwitch.Cursor != 0 || afterSwitch.TransportMode != "managed" {
		t.Fatalf("owner state after switch unexpected: %+v", afterSwitch)
	}

	// Owner enables opt-in & runs exchange: ONLY Entry #2 is pushed (cursor becomes 1, NOT 2 -> NO RE-SEND of Entry #1!).
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	postSync, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if postSync.Cursor != 1 || postSync.Queue != 0 || postSync.LastRun == nil || postSync.LastRun.Sent != 1 {
		t.Fatalf("expected exactly 1 envelope sent (no resend of already-sent entry): %+v", postSync)
	}
	restoreOwner()

	// Recipient switches to Managed Relay #2 using PeerToken and pulls Entry #2 cleanly!
	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	_, err = rec.SwitchV3TransportMode(recPass, "", "managed", "", swRes.PeerToken, "")
	deviceCheck(t, err)
	deviceCheck(t, rec.SetV3ExchangeEnabled(rec.devices.authID, true))
	deviceCheck(t, rec.RunV3Exchange(rec.devices.authID))
	recAccs, err := rec.GetAccounts()
	deviceCheck(t, err)
	if len(recAccs) != 3 {
		t.Fatalf("recipient expected 3 accounts after mode switch & sync, got %d", len(recAccs))
	}
	foundQueued := false
	for _, a := range recAccs {
		if strings.Contains(a.Title, "Queued Across Switch") {
			foundQueued = true
		}
	}
	if !foundQueued {
		t.Fatal("queued entry across switch did not arrive on recipient")
	}
	restoreRec()
}

func encodeHex32(b [32]byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, v := range b {
		out[i*2] = hexdigits[v>>4]
		out[i*2+1] = hexdigits[v&0x0f]
	}
	return string(out)
}
