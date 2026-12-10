package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncmerge"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncsession"
	"password-saver/internal/syncwire"
)

func deviceCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func deviceTestRecipient(t *testing.T, owner *App) *App {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")
	deviceCheck(t, os.MkdirAll(dir, 0700))
	previous, err := os.Getwd()
	deviceCheck(t, err)
	deviceCheck(t, os.Chdir(dir))
	defer func() { deviceCheck(t, os.Chdir(previous)) }()
	restore := setStorageDirectoryOverrideForTest(dir)
	defer restore()
	engine := owner.v2Session.engine
	path := filepath.Join(dir, dataFileV2)
	deviceCheck(t, SaveV2Vault(path, engine, migrationTestPassword, &Vault{Accounts: []Account{}}))
	deviceCheck(t, writeVaultSelector(filepath.Join(dir, vaultSelectorFile), vaultSelectorRecord{Format: "passwordsaver-vault-selector", Version: 1, Mode: selectorActiveV2, NativeV2: true, ActivatedV2SHA256: digestHex(readPasswordChangeTestFile(t, path))}))
	app := passwordChangeApp(t, engine)
	deviceCheck(t, app.unlockActiveV2ForBackend(migrationTestPassword, "", engine))
	app.idleTimeout = 0
	return app
}
func deviceTestPrepare(t *testing.T, app *App, code string) {
	t.Helper()
	p, e := app.PrepareV3Devices(migrationTestPassword, code)
	deviceCheck(t, e)
	deviceCheck(t, app.ConfirmV3Devices(p.Token, migrationTestPassword, code))
}

func TestDevicesUIBoundaryLifecycle(t *testing.T) {
	owner, engine, original := passwordChangeFixture(t, true)
	owner.idleTimeout = 0
	primary := readPasswordChangeTestFile(t, owner.v2Session.path)
	code := currentCode(t, original.TwoFASecret)
	if _, err := owner.PrepareV3Devices("wrong", code); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := owner.PrepareV3Devices(migrationTestPassword, "000000"); err == nil {
		t.Fatal("wrong TOTP accepted")
	}
	deviceTestPrepare(t, owner, code)
	status, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if status.State != "owner" || len(status.Fingerprint) != 64 {
		t.Fatalf("unexpected owner state: %+v", status)
	}
	recipient := deviceTestRecipient(t, owner)
	fp, err := recipient.BeginV3DeviceRequest(migrationTestPassword, "", status.Fingerprint)
	deviceCheck(t, err)
	transfer := t.TempDir()
	request := filepath.Join(transfer, "request.cbor")
	answer := filepath.Join(transfer, "answer.cbor")
	oldOpen, oldSave := deviceOpenFile, deviceSaveFile
	t.Cleanup(func() { deviceOpenFile, deviceSaveFile = oldOpen, oldSave })
	deviceSaveFile = func(context.Context, string) (string, error) { return request, nil }
	_, err = recipient.SaveV3DeviceRequest()
	deviceCheck(t, err)
	deviceOpenFile = func(context.Context) (string, error) { return request, nil }
	review, err := owner.ReviewV3DeviceRequest()
	deviceCheck(t, err)
	if review != fp {
		t.Fatal("fingerprints differ")
	}
	deviceSaveFile = func(context.Context, string) (string, error) { return answer, nil }
	if _, err = owner.IssueV3DeviceAnswer(migrationTestPassword, code, hex.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("unconfirmed fingerprint accepted")
	}
	_, err = owner.IssueV3DeviceAnswer(migrationTestPassword, code, fp)
	deviceCheck(t, err)
	deviceOpenFile = func(context.Context) (string, error) { return answer, nil }
	deviceCheck(t, recipient.AcceptV3DeviceAnswer(migrationTestPassword, "", status.Fingerprint))
	dbPath := filepath.Join(t.TempDir(), "relay.sqlite")
	relay, err := syncrelay.OpenDurable(dbPath)
	deviceCheck(t, err)
	defer relay.Close()
	var requests atomic.Int32
	var retirements atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/v1/revoke" && retirements.Add(1) == 1 {
			reply := httptest.NewRecorder()
			relay.ServeHTTP(reply, r)
			if reply.Code == 204 {
				panic(http.ErrAbortHandler)
			}
			http.Error(w, "synthetic retirement failure", reply.Code)
			return
		}
		relay.ServeHTTP(w, r)
	}))
	defer server.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	rawOwner, rawRecipient := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	deviceCheck(t, owner.ConfigureV3Relay(migrationTestPassword, code, server.URL, base64.RawURLEncoding.EncodeToString(rawOwner), ca))
	deviceCheck(t, recipient.ConfigureV3Relay(migrationTestPassword, "", server.URL, base64.RawURLEncoding.EncodeToString(rawRecipient), ca))
	// Relay setup and reopening must not strand an answer whose save was cancelled.
	deviceCheck(t, owner.OpenV3Devices(migrationTestPassword, code))
	answerRetry := filepath.Join(transfer, "answer-after-relay.cbor")
	deviceSaveFile = func(context.Context, string) (string, error) { return answerRetry, nil }
	_, err = owner.SaveV3DeviceAnswer()
	deviceCheck(t, err)
	if !bytes.Equal(readPasswordChangeTestFile(t, answer), readPasswordChangeTestFile(t, answerRetry)) {
		t.Fatal("relay setup changed prepared answer")
	}
	// Signed malformed app data must not consume a relay cursor, even when
	// the envelope is waiting for a writer-chain predecessor.
	beforeInvalid, e := owner.devices.store.ReadExchange(t.Context(), *owner.devices.config.Confirmed)
	deviceCheck(t, e)
	signing := ed25519.NewKeyFromSeed(recipient.devices.config.Seed)
	for _, sequence := range []uint64{1, 2} {
		for _, data := range [][]byte{[]byte(`null`), []byte(`{"id":"different-record"}`), []byte(`not json`)} {
			header := syncwire.Header{Type: 1, Version: 1, SpaceID: recipient.devices.config.Confirmed.Binding.SpaceID, Epoch: recipient.devices.config.Confirmed.Binding.Epoch, DeviceID: recipient.devices.config.Confirmed.Binding.DeviceID, Seq: sequence}
			if sequence > 1 {
				header.PrevHash = [32]byte{1}
			}
			wire, _, e := syncwire.SealOperation(header, syncwire.LocalOperation{RecordID: deviceRecordID("expected-record"), Action: syncmerge.Put, Data: data}, recipient.devices.config.Confirmed.EpochKey, signing)
			deviceCheck(t, e)
			if e = owner.devices.store.CommitExchange(t.Context(), *owner.devices.config.Confirmed, beforeInvalid.Generation, []replicastore.ExchangeEnvelope{{Wire: wire}}, 0, 100); !errors.Is(e, ErrVaultMigrationMismatch) {
				t.Fatalf("malformed signed record accepted: %v", e)
			}
			after, e := owner.devices.store.ReadExchange(t.Context(), *owner.devices.config.Confirmed)
			deviceCheck(t, e)
			if !reflect.DeepEqual(beforeInvalid, after) {
				t.Fatal("invalid app data changed SQLite state")
			}
		}
	}
	clear(signing)
	ownerState, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	recipientState, err := recipient.GetDevicesStatus()
	deviceCheck(t, err)
	deviceCheck(t, relay.Grant(t.Context(), ownerState.DeviceID, rawOwner, true))
	deviceCheck(t, relay.Grant(t.Context(), recipientState.DeviceID, rawRecipient, false))
	if err = owner.RunV3Exchange(owner.devices.authID); err == nil || requests.Load() != 0 {
		t.Fatal("network before opt-in")
	}
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	deviceCheck(t, recipient.SetV3ExchangeEnabled(recipient.devices.authID, true))
	oldAccessID := owner.devices.authID
	beforeAccess := requests.Load()
	deviceCheck(t, owner.UpdateV3RelayAccess(migrationTestPassword, code, base64.RawURLEncoding.EncodeToString(rawOwner), ca))
	if oldAccessID == owner.devices.authID || requests.Load() != beforeAccess {
		t.Fatal("access repair did not renew the locked session without network")
	}
	if err = owner.RunV3Exchange(oldAccessID); !errors.Is(err, syncsession.ErrSessionChanged) {
		t.Fatal("stale UI run reached a new transport")
	}
	if err = owner.DisconnectV3Exchange(oldAccessID); !errors.Is(err, syncsession.ErrSessionChanged) {
		t.Fatal("stale UI disconnect closed a new transport")
	}
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	for _, app := range []*App{owner, recipient} {
		got, e := app.GetAccounts()
		deviceCheck(t, e)
		for i := range got {
			got[i].SyncVersion = ""
		}
		if !reflect.DeepEqual(got, buildAccountSummaries(original.Accounts)) {
			t.Fatalf("snapshot IDs/data changed: %+v", got)
		}
	}
	id := original.Accounts[0].ID
	base, e := owner.GetAccounts()
	deviceCheck(t, e)
	var parent string
	for _, acc := range base {
		if acc.ID == id {
			parent = acc.SyncVersion
		}
	}
	deviceCheck(t, owner.UpdateV3Account(id, "offline edit", "one@example.test", "synthetic new value", parent))
	deviceCheck(t, recipient.DeleteV3Account(id, parent))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	deviceCheck(t, recipient.RunV3Exchange(recipient.devices.authID))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	conflict, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if len(conflict.Conflicts) != 1 || len(conflict.Conflicts[0].Versions) != 2 {
		t.Fatalf("missing edit/delete conflict: %+v", conflict)
	}
	// An editor still displaying the original version must not acknowledge
	// the deletion that Go has since received. Both previous variants survive.
	deviceCheck(t, owner.UpdateV3Account(id, "stale editor", "stale@example.test", "synthetic stale value", parent))
	stale, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if len(stale.Conflicts) != 1 || len(stale.Conflicts[0].Versions) != 3 {
		t.Fatal("stale UI edit silently consumed an unseen version")
	}
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	deviceCheck(t, recipient.RunV3Exchange(recipient.devices.authID))
	conflict, err = owner.GetDevicesStatus()
	deviceCheck(t, err)
	var keep string
	for _, v := range conflict.Conflicts[0].Versions {
		if !v.Deleted && v.Title == "offline edit" {
			keep = v.ID
		}
	}
	variant, e := owner.ReadV3ConflictVersion(conflict.Conflicts[0].RecordID, keep, conflict.Generation)
	deviceCheck(t, e)
	if variant.Title != "offline edit" {
		t.Fatal("conflict inspector returned the wrong version")
	}
	if err = owner.ResolveV3Conflict(conflict.Conflicts[0].RecordID, keep, conflict.Generation-1); err == nil {
		t.Fatal("stale conflict confirmation accepted")
	}
	deviceCheck(t, owner.ResolveV3Conflict(conflict.Conflicts[0].RecordID, keep, conflict.Generation))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	deviceCheck(t, recipient.RunV3Exchange(recipient.devices.authID))
	left, e := owner.GetAccounts()
	deviceCheck(t, e)
	right, e := recipient.GetAccounts()
	deviceCheck(t, e)
	if !reflect.DeepEqual(left, right) {
		t.Fatal("resolved replicas differ")
	}
	beforePause := requests.Load()
	deviceCheck(t, owner.PauseV3Exchange(owner.devices.authID, true))
	if err = owner.RunV3Exchange(owner.devices.authID); !errors.Is(err, syncsession.ErrSessionPaused) || requests.Load() != beforePause {
		t.Fatal("pause did not gate network")
	}
	deviceCheck(t, owner.PauseV3Exchange(owner.devices.authID, false))
	if requests.Load() != beforePause {
		t.Fatal("unpausing started exchange")
	}
	deviceCheck(t, owner.AddAccount("queued before lock", "local@example.test", "synthetic queued value"))
	queued, e := owner.GetDevicesStatus()
	deviceCheck(t, e)
	if e = owner.SelectV3DeviceRole("recipient", migrationTestPassword, code); e == nil {
		t.Fatal("role selection discarded a configured workspace")
	}
	afterRole, e := owner.GetDevicesStatus()
	deviceCheck(t, e)
	if !reflect.DeepEqual(queued, afterRole) {
		t.Fatal("role selection changed configured records/queue/state")
	}
	late := &lateDeviceRelay{entered: make(chan struct{}), release: make(chan struct{})}
	owner.devices.session, err = syncsession.NewStoredSession(t.Context(), owner.devices.store, *owner.devices.config.Confirmed, late)
	deviceCheck(t, err)
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	done := make(chan error, 1)
	go func() { done <- owner.RunV3Exchange(owner.devices.authID) }()
	select {
	case <-late.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("run did not reach relay")
	}
	owner.Logout()
	close(late.release)
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("late response accepted after lock")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("locked run did not finish")
	}
	if late.pulls.Load() != 0 {
		t.Fatal("pull started after locking")
	}
	deviceCheck(t, owner.unlockActiveV2ForBackend(migrationTestPassword, code, engine))
	deviceCheck(t, owner.OpenV3Devices(migrationTestPassword, code))
	reopened, e := owner.GetDevicesStatus()
	deviceCheck(t, e)
	if reopened.Queue != queued.Queue || reopened.Cursor != queued.Cursor || reopened.Enabled {
		t.Fatal("lock changed queue/cursor or retained opt-in")
	}
	noRequests := requests.Load()
	if err = owner.RunV3Exchange(owner.devices.authID); err == nil || requests.Load() != noRequests {
		t.Fatal("reopen started network without renewed opt-in")
	}
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	deviceCheck(t, recipient.RunV3Exchange(recipient.devices.authID))
	left, e = owner.GetAccounts()
	deviceCheck(t, e)
	// Durable revocation requires fresh password/TOTP re-authentication, rotates
	// owner credentials, archives the old epoch and activates the signed removal.
	if err = owner.RevokeV3Device(owner.devices.authID, "wrong-password", code, recipientState.DeviceID); err == nil {
		t.Fatal("revocation accepted wrong password")
	}
	if err = owner.RevokeV3Device(owner.devices.authID, migrationTestPassword, "000000", recipientState.DeviceID); err == nil {
		t.Fatal("revocation accepted wrong TOTP")
	}
	deviceCheck(t, owner.RevokeV3Device(owner.devices.authID, migrationTestPassword, code, recipientState.DeviceID))
	if _, err = owner.SaveV3DeviceAnswer(); err == nil {
		t.Fatal("revoked device could still receive its old answer")
	}
	if err = recipient.RunV3Exchange(recipient.devices.authID); err == nil {
		t.Fatal("revoked recipient kept relay access")
	}
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	deviceCheck(t, owner.DisconnectV3Exchange(owner.devices.authID))
	if err = owner.RunV3Exchange(owner.devices.authID); err == nil {
		t.Fatal("disconnected exchange ran")
	}
	export := filepath.Join(t.TempDir(), "verified.v2.enc")
	deviceSaveFile = func(context.Context, string) (string, error) { return export, nil }
	_, err = owner.ExportV3AndReturnLocal(migrationTestPassword, code)
	deviceCheck(t, err)
	exported, e := readV2VaultAt(export, engine, migrationTestPassword)
	deviceCheck(t, e)
	for i := range left {
		left[i].SyncVersion = ""
	}
	if !reflect.DeepEqual(buildAccountSummaries(exported.Accounts), left) {
		t.Fatal("export differs from resolved snapshot")
	}
	deviceCheck(t, owner.AddAccount("local only", "synthetic", "synthetic local secret"))
	before := requests.Load()
	owner.Logout()
	if _, err = owner.GetDevicesStatus(); err == nil {
		t.Fatal("state exposed while locked")
	}
	// Reopen via the authenticated source; never fall back to its old accounts.
	deviceCheck(t, owner.unlockActiveV2ForBackend(migrationTestPassword, code, engine))
	if _, err = owner.GetAccounts(); !errors.Is(err, errDeviceWorkspaceClosed) {
		t.Fatalf("silent source fallback: %v", err)
	}
	deviceCheck(t, owner.OpenV3Devices(migrationTestPassword, code))
	got, e := owner.GetAccounts()
	deviceCheck(t, e)
	if len(got) != len(left)+1 {
		t.Fatal("local changes lost after reopen")
	}
	if before != requests.Load() {
		t.Fatal("opening local copy used network")
	}
	if !bytes.Equal(primary, readPasswordChangeTestFile(t, owner.v2Session.path)) {
		t.Fatal("source vault rewritten")
	}
}

func TestDevicesSetupCanBeCancelledWithoutChangingSource(t *testing.T) {
	app, _, original := passwordChangeFixture(t, false)
	primary := readPasswordChangeTestFile(t, app.v2Session.path)
	p, err := app.PrepareV3Devices(migrationTestPassword, "")
	deviceCheck(t, err)
	generated := app.deviceMigration.candidate.profile
	app.CancelV3DevicesPreparation("wrong token")
	if app.deviceMigration == nil {
		t.Fatal("foreign cancel consumed preparation")
	}
	app.CancelV3DevicesPreparation(p.Token)
	if _, err = os.Stat(generated); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cancelled temporary copy retained")
	}
	deviceTestPrepare(t, app, "")
	deviceCheck(t, app.CancelV3DeviceSetup(migrationTestPassword, ""))
	got, err := app.GetAccounts()
	deviceCheck(t, err)
	if !reflect.DeepEqual(got, buildAccountSummaries(original.Accounts)) {
		t.Fatal("setup cancellation changed source accounts")
	}
	if !bytes.Equal(primary, readPasswordChangeTestFile(t, app.v2Session.path)) {
		t.Fatal("setup cancellation rewrote source")
	}
}

type lateDeviceRelay struct {
	entered, release chan struct{}
	pulls            atomic.Int32
}

func (r *lateDeviceRelay) Push(context.Context, []byte) (uint64, error) {
	close(r.entered)
	<-r.release
	return 500, nil
}
func (r *lateDeviceRelay) Pull(context.Context, uint64, int) ([]syncrelay.Entry, uint64, error) {
	r.pulls.Add(1)
	return nil, 0, nil
}
