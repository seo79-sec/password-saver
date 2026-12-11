package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/syncpair"
	"password-saver/internal/syncrelay"
)

func TestConfirmAndEnable2FAHardening(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	defer app.Logout()

	// Reject arbitrary caller-supplied secret when Generate2FA was never called.
	arbitrary := "KRUGS4ZANFZSAYJA"
	app.totpFailures = 3
	if err := app.ConfirmAndEnable2FA(arbitrary, currentCode(t, arbitrary)); err == nil {
		t.Fatal("accepted arbitrary secret without Generate2FA")
	}
	if app.totpFailures != 3 {
		t.Fatalf("totpFailures altered on rejected arbitrary secret: %d", app.totpFailures)
	}

	setup, err := app.Generate2FA()
	if err != nil {
		t.Fatal(err)
	}
	// Reject mismatched secret even when a valid code for that other secret is supplied.
	if err := app.ConfirmAndEnable2FA(arbitrary, currentCode(t, arbitrary)); err == nil {
		t.Fatal("accepted mismatched secret while another pending secret existed")
	}
	// Reject expired pending setup.
	app.pendingTOTP.expires = time.Now().Add(-time.Second)
	if err := app.ConfirmAndEnable2FA(setup.Secret, currentCode(t, setup.Secret)); err == nil {
		t.Fatal("accepted expired pending 2FA setup")
	}
	// Fresh setup succeeds and clears pending state.
	setup, err = app.Generate2FA()
	if err != nil {
		t.Fatal(err)
	}
	if err := app.ConfirmAndEnable2FA(setup.Secret, currentCode(t, setup.Secret)); err != nil {
		t.Fatalf("valid 2FA setup failed: %v", err)
	}
	if app.pendingTOTP.secret != "" || app.totpFailures != 0 {
		t.Fatal("pending 2FA state or failure count not cleared after successful enable")
	}
	// Cannot overwrite already-enabled 2FA or reset totpFailures.
	app.totpFailures = 2
	if _, err := app.Generate2FA(); err == nil {
		t.Fatal("Generate2FA allowed regenerating while 2FA already enabled")
	}
	if err := app.ConfirmAndEnable2FA(setup.Secret, currentCode(t, setup.Secret)); err == nil {
		t.Fatal("ConfirmAndEnable2FA allowed overwriting already-enabled 2FA")
	}
	if app.totpFailures != 2 {
		t.Fatalf("totpFailures reset while 2FA already enabled: %d", app.totpFailures)
	}
}

func TestCreateV2VaultRejectsShortMultiBytePassword(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")
	deviceCheck(t, os.MkdirAll(dir, 0700))
	restore := setStorageDirectoryOverrideForTest(dir)
	defer restore()

	engine, err := cryptov2.NewEngine(cryptov2.Options{
		KDF: cryptov2.KDFConfig{Time: 2, MemoryKiB: 19 * 1024, Threads: 1},
	})
	deviceCheck(t, err)
	app := passwordChangeApp(t, engine)
	if err := app.CreateV2Vault("пароль"); !errors.Is(err, cryptov2.ErrPasswordTooShort) {
		t.Fatalf("CreateV2Vault accepted 6-rune Cyrillic password (12 UTF-8 bytes): %v", err)
	}
	deviceCheck(t, app.CreateV2Vault("парольдлиной"))
	app.Logout()
}

func TestWorkspaceGuardsBlockImportPhoneTransferAnd2FA(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)
	defer app.Logout()
	app.idleTimeout = 0
	deviceTestPrepare(t, app, "")

	checkBlocked := func(label string, closedWorkspace bool) {
		t.Helper()
		if closedWorkspace {
			if _, err := app.SelectExternalV2Import(true); !errors.Is(err, errDeviceWorkspaceClosed) {
				t.Fatalf("%s: SelectExternalV2Import(true) = %v, want errDeviceWorkspaceClosed", label, err)
			}
			if err := app.ConfirmAndEnable2FA("KRUGS4ZANFZSAYJA", "000000"); !errors.Is(err, errDeviceWorkspaceClosed) {
				t.Fatalf("%s: ConfirmAndEnable2FA = %v, want errDeviceWorkspaceClosed", label, err)
			}
			if _, err := app.BeginPhoneTransfer("127.0.0.1"); !errors.Is(err, errDeviceWorkspaceClosed) {
				t.Fatalf("%s: BeginPhoneTransfer = %v, want errDeviceWorkspaceClosed", label, err)
			}
		}
	}
	checkBlocked("open v3 workspace", false)

	// Also blocked when v3 workspace exists on disk but is closed after re-login.
	dir := filepath.Dir(app.v2Session.path)
	app.Logout()
	restore := setStorageDirectoryOverrideForTest(dir)
	defer restore()
	deviceCheck(t, app.unlockActiveV2ForBackend(migrationTestPassword, "", engine))
	checkBlocked("closed v3 workspace", true)
}

func TestV3ReconnectPauseAccessTLSAndPathHardening(t *testing.T) {
	owner, engine, _ := passwordChangeFixture(t, false)
	owner.idleTimeout = 0
	deviceTestPrepare(t, owner, "")
	recipient := deviceTestRecipient(t, owner)
	defer func() { owner.Logout(); recipient.Logout() }()

	status, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	fp, err := recipient.BeginV3DeviceRequest(migrationTestPassword, "", status.Fingerprint)
	deviceCheck(t, err)

	oldOpen, oldSave := deviceOpenFile, deviceSaveFile
	t.Cleanup(func() { deviceOpenFile, deviceSaveFile = oldOpen, oldSave })

	// SaveV3DeviceRequest rejects paths inside active vault directory.
	insideRecipient := filepath.Join(filepath.Dir(recipient.v2Session.path), "request.cbor")
	deviceSaveFile = func(context.Context, string) (string, error) { return insideRecipient, nil }
	if _, err := recipient.SaveV3DeviceRequest(); err == nil {
		t.Fatal("SaveV3DeviceRequest allowed saving inside vault directory")
	}

	transfer := t.TempDir()
	reqPath := filepath.Join(transfer, "request.cbor")
	ansPath := filepath.Join(transfer, "answer.cbor")
	cpPath := filepath.Join(transfer, "checkpoint.cbor")
	deviceSaveFile = func(context.Context, string) (string, error) { return reqPath, nil }
	_, err = recipient.SaveV3DeviceRequest()
	deviceCheck(t, err)

	deviceOpenFile = func(context.Context) (string, error) { return reqPath, nil }
	_, err = owner.ReviewV3DeviceRequest()
	deviceCheck(t, err)

	// The answer is prepared before the picker. Reject an unsafe destination
	// without exporting anything; retain the exact approved result for retry.
	insideOwner := filepath.Join(filepath.Dir(owner.v2Session.path), "answer.cbor")
	deviceSaveFile = func(context.Context, string) (string, error) { return insideOwner, nil }
	origMembership := bytes.Clone(owner.devices.config.Membership)
	if _, err := owner.IssueV3DeviceAnswer(migrationTestPassword, "", fp); err == nil {
		t.Fatal("IssueV3DeviceAnswer allowed saving inside vault directory")
	}
	if bytes.Equal(owner.devices.config.Membership, origMembership) || len(owner.devices.answer) == 0 {
		t.Fatal("IssueV3DeviceAnswer lost its prepared result on rejected path")
	}
	preparedAnswer := bytes.Clone(owner.devices.answer)
	if _, err = os.Stat(insideOwner); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unsafe export was written")
	}

	// AcceptV3DeviceAnswer accepts reading files >2 MiB up to syncpair.MaxAnswerSize
	// (rejecting invalid CBOR rather than "Файл слишком большой").
	largeInvalid := filepath.Join(transfer, "three-mib.cbor")
	deviceCheck(t, os.WriteFile(largeInvalid, make([]byte, 3<<20), 0600))
	deviceOpenFile = func(context.Context) (string, error) { return largeInvalid, nil }
	err = recipient.AcceptV3DeviceAnswer(migrationTestPassword, "", status.Fingerprint)
	if err == nil || strings.Contains(err.Error(), "слишком большой") {
		t.Fatalf("AcceptV3DeviceAnswer failed with unexpected size limit error: %v", err)
	}
	if syncpair.MaxAnswerSize != (8<<20)+(4<<10) {
		t.Fatalf("unexpected MaxAnswerSize: %d", syncpair.MaxAnswerSize)
	}

	// ConfigureV3Relay error leaves d.config untouched when pairing is incomplete.
	rawOwner := bytes.Repeat([]byte{0x51}, 32)
	rawRecipient := bytes.Repeat([]byte{0x52}, 32)
	ownerTok := base64.RawURLEncoding.EncodeToString(rawOwner)
	recipientTok := base64.RawURLEncoding.EncodeToString(rawRecipient)
	if err := recipient.ConfigureV3Relay(migrationTestPassword, "", "https://localhost:8443", recipientTok, ""); err == nil {
		t.Fatal("ConfigureV3Relay succeeded before pairing completed")
	}
	if recipient.devices.config.RelayURL != "" || recipient.devices.config.Token != "" {
		t.Fatal("ConfigureV3Relay mutated in-memory config on error")
	}

	deviceSaveFile = func(context.Context, string) (string, error) { return ansPath, nil }
	_, err = owner.IssueV3DeviceAnswer(migrationTestPassword, "", fp)
	deviceCheck(t, err)
	if !bytes.Equal(preparedAnswer, readPasswordChangeTestFile(t, ansPath)) {
		t.Fatal("retry changed approved answer")
	}
	deviceOpenFile = func(context.Context) (string, error) { return ansPath, nil }
	deviceCheck(t, recipient.AcceptV3DeviceAnswer(migrationTestPassword, "", status.Fingerprint))

	// Durable relay with controllable blocking GET and custom conflict injection.
	relay, err := syncrelay.OpenDurable(filepath.Join(t.TempDir(), "relay.sqlite"))
	deviceCheck(t, err)
	defer relay.Close()
	var blockGet atomic.Bool
	var forceConflict atomic.Bool
	enteredGet := make(chan struct{}, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && blockGet.CompareAndSwap(true, false) {
			enteredGet <- struct{}{}
			<-r.Context().Done()
			return
		}
		if r.URL.Path == "/v1/revoke" && forceConflict.Load() {
			http.Error(w, "synthetic conflict", http.StatusConflict)
			return
		}
		relay.ServeHTTP(w, r)
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))

	// Configure with uppercase HTTPS:// scheme — must normalize to https://.
	upperURL := "HTTPS://" + strings.TrimPrefix(server.URL, "https://")
	deviceCheck(t, owner.ConfigureV3Relay(migrationTestPassword, "", upperURL, ownerTok, ca))
	deviceCheck(t, recipient.ConfigureV3Relay(migrationTestPassword, "", upperURL, recipientTok, ca))
	if owner.devices.config.Confirmed.Binding.RelayURL != server.URL {
		t.Fatalf("RelayURL not normalized: got %q want %q", owner.devices.config.Confirmed.Binding.RelayURL, server.URL)
	}

	ownerState, _ := owner.GetDevicesStatus()
	recipientState, _ := recipient.GetDevicesStatus()
	deviceCheck(t, relay.Grant(t.Context(), ownerState.DeviceID, rawOwner, true))
	deviceCheck(t, relay.Grant(t.Context(), recipientState.DeviceID, rawRecipient, false))

	// Exclusive TLS 1.3 enforcement in relayClient().
	tls12Server := httptest.NewUnstartedServer(handler)
	tls12Server.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	tls12Server.StartTLS()
	defer tls12Server.Close()
	tls12CA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tls12Server.Certificate().Raw}))
	tls12Probe := &deviceWorkspace{config: deviceConfig{RelayURL: tls12Server.URL, Token: ownerTok, CAPEM: tls12CA}}
	probeClient, err := tls12Probe.relayClient()
	deviceCheck(t, err)
	if _, _, err := probeClient.Pull(t.Context(), 0, 1); err == nil {
		t.Fatal("relayClient negotiated TLS 1.2 instead of requiring TLS 1.3")
	}

	// Owner exports checkpoint at cursor 0 (after opt-in).
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	deviceSaveFile = func(context.Context, string) (string, error) { return cpPath, nil }
	_, err = owner.ExportV3ReconnectCheckpoint(owner.devices.authID, migrationTestPassword, "")
	deviceCheck(t, err)

	// Recipient pauses BEFORE disconnecting; reconnect must NOT be trapped by ErrSessionPaused.
	deviceCheck(t, recipient.PauseV3Exchange(recipient.devices.authID, true))
	deviceCheck(t, recipient.DisconnectV3Exchange(recipient.devices.authID))
	if recipient.devices.paused {
		t.Fatal("DisconnectV3Exchange did not clear paused flag")
	}
	deviceOpenFile = func(context.Context) (string, error) { return cpPath, nil }
	_, err = recipient.ImportV3ReconnectCheckpoint(recipient.devices.authID)
	deviceCheck(t, err)
	if _, err := recipient.ReviewV3Reconnect(recipient.devices.authID); err != nil {
		t.Fatalf("ReviewV3Reconnect failed after pause+disconnect: %v", err)
	}

	// UpdateV3RelayAccess works while disconnected (e.g. rotating an expired 14-day CA cert).
	// Generate a genuinely distinct self-signed CA (httptest.NewTLSServer reuses a fixed cert).
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	deviceCheck(t, err)
	otherTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "Unrelated Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	otherDER, err := x509.CreateCertificate(rand.Reader, otherTmpl, otherTmpl, &otherKey.PublicKey, otherKey)
	deviceCheck(t, err)
	otherCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherDER}))
	deviceCheck(t, recipient.UpdateV3RelayAccess(migrationTestPassword, "", recipientTok, otherCA))
	if _, err := recipient.ReviewV3Reconnect(recipient.devices.authID); err == nil {
		t.Fatal("exclusive CA pin accepted unrelated server certificate")
	}
	deviceCheck(t, recipient.UpdateV3RelayAccess(migrationTestPassword, "", recipientTok, ca))

	// Reopen disconnected workspace (d.session == nil) and verify PauseV3Exchange cancels in-flight review.
	rDir := filepath.Dir(recipient.v2Session.path)
	recipient.Logout()
	restoreR := setStorageDirectoryOverrideForTest(rDir)
	deviceCheck(t, recipient.unlockActiveV2ForBackend(migrationTestPassword, "", engine))
	restoreR()
	deviceCheck(t, recipient.OpenV3Devices(migrationTestPassword, ""))
	if recipient.devices.session != nil {
		t.Fatal("expected nil session after reopening disconnected workspace")
	}
	_, err = recipient.ImportV3ReconnectCheckpoint(recipient.devices.authID)
	deviceCheck(t, err)
	blockGet.Store(true)
	reviewDone := make(chan error, 1)
	go func() {
		_, rErr := recipient.ReviewV3Reconnect(recipient.devices.authID)
		reviewDone <- rErr
	}()
	select {
	case <-enteredGet:
	case <-time.After(3 * time.Second):
		t.Fatal("ReviewV3Reconnect did not hit server")
	}
	if err := recipient.PauseV3Exchange(recipient.devices.authID, true); err != nil {
		t.Fatalf("PauseV3Exchange failed to cancel in-flight review with nil session: %v", err)
	}
	select {
	case rErr := <-reviewDone:
		if rErr == nil {
			t.Fatal("cancelled ReviewV3Reconnect succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PauseV3Exchange did not cancel in-flight ReviewV3Reconnect")
	}
	if recipient.devices.paused {
		t.Fatal("PauseV3Exchange set paused=true on disconnected workspace with nil session")
	}

	// RevokeV3Device: NextToken rolls back when d.save() fails.
	savedMeta := owner.devices.meta
	closedMeta, metaPlain, err := engine.Unlock(migrationTestPassword, readPasswordChangeTestFile(t, filepath.Join(owner.devices.dir, "workspace.v2.enc")))
	clear(metaPlain)
	deviceCheck(t, err)
	closedMeta.Close()
	owner.devices.meta = closedMeta
	if err := owner.RevokeV3Device(owner.devices.authID, migrationTestPassword, "", recipientState.DeviceID); err == nil {
		t.Fatal("RevokeV3Device succeeded when workspace save failed")
	}
	if owner.devices.config.NextToken != "" {
		t.Fatal("NextToken was not rolled back after failed d.save()")
	}
	owner.devices.meta = savedMeta

	// UpdateV3RelayAccess is allowed while removal is pending (e.g. renewed CA cert).
	deviceCheck(t, owner.UpdateV3RelayAccess(migrationTestPassword, "", ownerTok, ca))

	// Non-401 error (HTTP 409) is NOT masked as HTTP 401 by nextClient retry.
	forceConflict.Store(true)
	err = owner.RevokeV3Device(owner.devices.authID, migrationTestPassword, "", recipientState.DeviceID)
	if err == nil || !strings.Contains(err.Error(), "409") || errors.Is(err, syncrelay.ErrUnauthorized) {
		t.Fatalf("HTTP 409 was masked or missing: %v", err)
	}
	forceConflict.Store(false)

	// Uppercase device ID is normalized to lowercase hex and succeeds.
	deviceCheck(t, owner.RevokeV3Device(owner.devices.authID, migrationTestPassword, "", strings.ToUpper(recipientState.DeviceID)))
}
