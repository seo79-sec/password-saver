package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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

	"password-saver/internal/syncrelay"
	"password-saver/internal/syncsession"
)

func TestDevicesSignedReconnectPreparation(t *testing.T) {
	for _, queued := range []bool{false, true} {
		t.Run(map[bool]string{false: "empty queue", true: "unsent queue"}[queued], func(t *testing.T) { testDevicesSignedReconnectPreparation(t, queued) })
	}
	t.Run("cancel in-flight review on lock", func(t *testing.T) { testDevicesSignedReconnectPreparation(t, false, true) })
}

func testDevicesSignedReconnectPreparation(t *testing.T, queued bool, cancelRead ...bool) {
	owner, engine, _ := passwordChangeFixture(t, false)
	owner.idleTimeout = 0
	deviceTestPrepare(t, owner, "")
	recipient := deviceTestRecipient(t, owner)
	status, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	fp, err := recipient.BeginV3DeviceRequest(migrationTestPassword, "", status.Fingerprint)
	deviceCheck(t, err)
	dir := t.TempDir()
	request, answer, checkpoint := filepath.Join(dir, "request.cbor"), filepath.Join(dir, "answer.cbor"), filepath.Join(dir, "checkpoint.cbor")
	oldOpen, oldSave := deviceOpenFile, deviceSaveFile
	t.Cleanup(func() { deviceOpenFile, deviceSaveFile = oldOpen, oldSave; owner.Logout(); recipient.Logout() })
	deviceSaveFile = func(context.Context, string) (string, error) { return request, nil }
	_, err = recipient.SaveV3DeviceRequest()
	deviceCheck(t, err)
	deviceOpenFile = func(context.Context) (string, error) { return request, nil }
	_, err = owner.ReviewV3DeviceRequest()
	deviceCheck(t, err)
	deviceSaveFile = func(context.Context, string) (string, error) { return answer, nil }
	_, err = owner.IssueV3DeviceAnswer(migrationTestPassword, "", fp)
	deviceCheck(t, err)
	deviceOpenFile = func(context.Context) (string, error) { return answer, nil }
	deviceCheck(t, recipient.AcceptV3DeviceAnswer(migrationTestPassword, "", status.Fingerprint))
	log := syncrelay.NewLog(128, 128*syncrelay.MaxEnvelopeSize)
	token := bytes.Repeat([]byte{7}, 32)
	handler := syncrelay.NewHandler(log, sha256.Sum256(token))
	var requests, writes atomic.Int32
	var blockRead atomic.Bool
	entered := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method == http.MethodGet && blockRead.CompareAndSwap(true, false) {
			close(entered)
			<-r.Context().Done()
			return
		}
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	for _, app := range []*App{owner, recipient} {
		deviceCheck(t, app.ConfigureV3Relay(migrationTestPassword, "", server.URL, base64.RawURLEncoding.EncodeToString(token), ca))
	}
	deviceSaveFile = func(context.Context, string) (string, error) { return checkpoint, nil }
	if _, err := owner.ExportV3ReconnectCheckpoint(owner.devices.authID, "wrong", ""); err == nil {
		t.Fatal("export ignored authentication")
	}
	if _, err := owner.ExportV3ReconnectCheckpoint("stale", migrationTestPassword, ""); !errors.Is(err, syncsession.ErrSessionChanged) {
		t.Fatal("stale export accepted")
	}
	if _, err := owner.ExportV3ReconnectCheckpoint(owner.devices.authID, migrationTestPassword, ""); !errors.Is(err, syncsession.ErrSessionInactive) || requests.Load() != 0 {
		t.Fatal("export made network requests without opt-in")
	}
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	deviceCheck(t, owner.AddAccount("not yet exchanged", "synthetic", "synthetic checkpoint secret"))
	if _, err := owner.ExportV3ReconnectCheckpoint(owner.devices.authID, migrationTestPassword, ""); err == nil {
		t.Fatal("exported ahead snapshot")
	}
	if _, err := os.Stat(checkpoint); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed export left a file")
	}
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	beforeOwner, err := owner.devices.store.ReadExchange(t.Context(), *owner.devices.config.Confirmed)
	deviceCheck(t, err)
	writeCount := writes.Load()
	_, err = owner.ExportV3ReconnectCheckpoint(owner.devices.authID, migrationTestPassword, "")
	deviceCheck(t, err)
	if writes.Load() != writeCount {
		t.Fatal("export sent a mutating relay request")
	}
	afterOwner, err := owner.devices.store.ReadExchange(t.Context(), *owner.devices.config.Confirmed)
	deviceCheck(t, err)
	if !reflect.DeepEqual(beforeOwner, afterOwner) {
		t.Fatal("export changed connected SQLite")
	}
	data := readPasswordChangeTestFile(t, checkpoint)
	if bytes.Contains(data, []byte("synthetic checkpoint secret")) {
		t.Fatal("export exposed a password")
	}
	var queuedWire []byte
	if queued {
		deviceCheck(t, recipient.AddAccount("offline recipient", "synthetic", "synthetic queued secret"))
		view, err := recipient.devices.store.ReadExchange(t.Context(), *recipient.devices.config.Confirmed)
		deviceCheck(t, err)
		queuedWire = bytes.Clone(view.State.Journal[len(view.State.Journal)-1].Wire)
	}
	deviceCheck(t, recipient.DisconnectV3Exchange(recipient.devices.authID))
	disconnected, err := recipient.devices.store.ReadExchange(t.Context(), *recipient.devices.config.Confirmed)
	deviceCheck(t, err)
	if disconnected.State == nil || !disconnected.State.Disconnected {
		t.Fatalf("disconnect not persisted: %+v", disconnected.State)
	}
	recipientDir := filepath.Dir(recipient.v2Session.path)
	recipient.Logout()
	restoreRecipient := setStorageDirectoryOverrideForTest(recipientDir)
	deviceCheck(t, recipient.unlockActiveV2ForBackend(migrationTestPassword, "", engine))
	restoreRecipient()
	deviceCheck(t, recipient.OpenV3Devices(migrationTestPassword, ""))
	d := recipient.devices
	before, err := d.store.ReadExchange(t.Context(), *d.config.Confirmed)
	deviceCheck(t, err)
	if before.State == nil || !before.State.Disconnected {
		t.Fatalf("reopen lost disconnect: %s %+v", d.dir, before.State)
	}
	dbPath := filepath.Join(d.dir, "exchange.sqlite")
	dbBefore := readPasswordChangeTestFile(t, dbPath)
	metaBefore := readPasswordChangeTestFile(t, filepath.Join(d.dir, "workspace.v2.enc"))
	deviceOpenFile = func(context.Context) (string, error) { return checkpoint, nil }
	requestCount := requests.Load()
	var previous DeviceReconnectPreview
	for range 2 {
		preview, err := recipient.ImportV3ReconnectCheckpoint(d.authID)
		deviceCheck(t, err)
		if preview.Cursor != 1 || preview.Comparison != "mismatch" || len(preview.CheckpointSHA256) != 64 || d.reconnect == nil || d.reconnect.cursor != 1 {
			t.Fatalf("invalid preview: %+v", preview)
		}
		if previous.Comparison != "" && previous != preview {
			t.Fatal("same files verified differently after reopen")
		}
		previous = preview
	}
	if requests.Load() != requestCount {
		t.Fatal("offline import contacted relay")
	}
	saved := d.reconnect
	bad := bytes.Clone(data)
	bad[len(bad)-1] ^= 1
	badPath := filepath.Join(dir, "bad.cbor")
	deviceCheck(t, os.WriteFile(badPath, bad, 0600))
	deviceOpenFile = func(context.Context) (string, error) { return badPath, nil }
	if preview, err := recipient.ImportV3ReconnectCheckpoint(d.authID); err == nil || preview != (DeviceReconnectPreview{}) || d.reconnect != saved {
		t.Fatal("failed signature verification changed prepared input")
	}
	deviceCheck(t, os.WriteFile(badPath, []byte{0xa0}, 0600))
	if _, err := recipient.ImportV3ReconnectCheckpoint(d.authID); err == nil {
		t.Fatal("accepted malformed file")
	}
	after, err := d.store.ReadExchange(t.Context(), *d.config.Confirmed)
	deviceCheck(t, err)
	if !reflect.DeepEqual(before, after) || !bytes.Equal(dbBefore, readPasswordChangeTestFile(t, dbPath)) || !bytes.Equal(metaBefore, readPasswordChangeTestFile(t, filepath.Join(d.dir, "workspace.v2.enc"))) {
		t.Fatal("import changed persisted profile")
	}
	plaintext := saved.point.Wire
	if len(cancelRead) > 0 && cancelRead[0] {
		blockRead.Store(true)
		done := make(chan error, 1)
		t.Cleanup(func() { recipient.Logout() })
		go func() { _, err := recipient.ReviewV3Reconnect(d.authID); done <- err }()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("HTTPS review did not start")
		}
		recipient.Logout()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("late read succeeded after lock")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("lock did not cancel HTTPS")
		}
		if !bytes.Equal(plaintext, make([]byte, len(plaintext))) || !bytes.Equal(dbBefore, readPasswordChangeTestFile(t, dbPath)) {
			t.Fatal("cancelled read retained plaintext or changed SQLite")
		}
		return
	}
	// An explicit read needs full unlock but no exchange opt-in. Applying the
	// review and authorizing a new session are separate capability-bound actions.
	oldSessionID := d.authID
	review, err := recipient.ReviewV3Reconnect(d.authID)
	deviceCheck(t, err)
	if review.Stage != "review" || (queued && review.Remaining != 1) || (!queued && review.Remaining != 0) {
		t.Fatalf("unexpected network review: %+v", review)
	}
	current, err := d.store.ReadExchange(t.Context(), *d.config.Confirmed)
	deviceCheck(t, err)
	if !reflect.DeepEqual(before, current) {
		t.Fatal("HTTPS review changed SQLite")
	}
	if _, err := recipient.ApplyV3ReconnectReview(d.authID, "stale-token"); !errors.Is(err, syncsession.ErrSessionChanged) {
		t.Fatal("stale review capability accepted")
	}
	stage, err := recipient.ApplyV3ReconnectReview(d.authID, review.Token)
	deviceCheck(t, err)
	if (queued && stage.Stage != "send") || (!queued && stage.Stage != "matching") {
		t.Fatalf("unexpected consent stage: %+v", stage)
	}
	writeCount = writes.Load()
	if _, err := recipient.ResumeV3Reconnect(d.authID, ""); !errors.Is(err, syncsession.ErrSessionChanged) {
		t.Fatal("empty consent capability accepted")
	}
	opened, err := recipient.ResumeV3Reconnect(d.authID, stage.Token)
	deviceCheck(t, err)
	if opened.Stage != "connected" || d.authID == oldSessionID || writes.Load() != writeCount || d.enabled {
		t.Fatal("resume sent data or retained old session authorization")
	}
	if err := recipient.RunV3Exchange(d.authID); !errors.Is(err, syncsession.ErrSessionInactive) {
		t.Fatal("resumed without opt-in")
	}
	deviceCheck(t, recipient.SetV3ExchangeEnabled(d.authID, true))
	deviceCheck(t, recipient.RunV3Exchange(d.authID))
	if queued {
		page, err := log.List(1, 1)
		deviceCheck(t, err)
		if len(page) != 1 || !bytes.Equal(page[0].Wire, queuedWire) {
			t.Fatal("UI path resealed the queued envelope")
		}
	} else if writes.Load() != writeCount {
		t.Fatal("empty queue sent a POST")
	}
	recipient.Logout()
	if !bytes.Equal(plaintext, make([]byte, len(plaintext))) {
		t.Fatal("lock retained prepared checkpoint plaintext")
	}
	if _, err := recipient.ImportV3ReconnectCheckpoint(d.authID); err == nil {
		t.Fatal("locked profile imported a file")
	}
	// A lock while the save dialog is open prevents both GETs and file writes.
	latePath := filepath.Join(dir, "late.cbor")
	deviceSaveFile = func(context.Context, string) (string, error) { owner.Logout(); return latePath, nil }
	requestCount = requests.Load()
	if _, err := owner.ExportV3ReconnectCheckpoint(owner.devices.authID, migrationTestPassword, ""); !errors.Is(err, ErrVaultSessionClosed) {
		t.Fatalf("late dialog: %v", err)
	}
	if requests.Load() != requestCount {
		t.Fatal("late dialog started network")
	}
	if _, err := os.Stat(latePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("late dialog created file")
	}
}
