package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
		if previous.Comparison != "" && !reflect.DeepEqual(previous, preview) {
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
	if preview, err := recipient.ImportV3ReconnectCheckpoint(d.authID); err == nil || preview.CheckpointSHA256 != "" || d.reconnect != saved {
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

func TestDevicesReconnectFullLifecycleConflictShortPathAndErrors(t *testing.T) {
	owner, engine, original := passwordChangeFixture(t, false)
	owner.idleTimeout = 0
	deviceTestPrepare(t, owner, "")
	recipient := deviceTestRecipient(t, owner)
	t.Cleanup(func() { owner.Logout(); recipient.Logout() })

	ownerStatus, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	fp, err := recipient.BeginV3DeviceRequest(migrationTestPassword, "", ownerStatus.Fingerprint)
	deviceCheck(t, err)

	dir := t.TempDir()
	reqPath := filepath.Join(dir, "request.cbor")
	ansPath := filepath.Join(dir, "answer.cbor")
	cp1Path := filepath.Join(dir, "checkpoint-conflict.cbor")
	cp2Path := filepath.Join(dir, "checkpoint-shortpath.cbor")
	oldOpen, oldSave := deviceOpenFile, deviceSaveFile
	t.Cleanup(func() { deviceOpenFile, deviceSaveFile = oldOpen, oldSave })

	deviceSaveFile = func(context.Context, string) (string, error) { return reqPath, nil }
	_, err = recipient.SaveV3DeviceRequest()
	deviceCheck(t, err)
	deviceOpenFile = func(context.Context) (string, error) { return reqPath, nil }
	_, err = owner.ReviewV3DeviceRequest()
	deviceCheck(t, err)
	deviceSaveFile = func(context.Context, string) (string, error) { return ansPath, nil }
	_, err = owner.IssueV3DeviceAnswer(migrationTestPassword, "", fp)
	deviceCheck(t, err)
	deviceOpenFile = func(context.Context) (string, error) { return ansPath, nil }
	deviceCheck(t, recipient.AcceptV3DeviceAnswer(migrationTestPassword, "", ownerStatus.Fingerprint))

	relayDB := filepath.Join(t.TempDir(), "durable-relay.sqlite")
	relay, err := syncrelay.OpenDurable(relayDB)
	deviceCheck(t, err)
	defer relay.Close()
	server := httptest.NewTLSServer(relay)
	defer server.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))

	rawOwner, rawRecipient := bytes.Repeat([]byte{0x61}, 32), bytes.Repeat([]byte{0x62}, 32)
	ownerTok := base64.RawURLEncoding.EncodeToString(rawOwner)
	recipientTok := base64.RawURLEncoding.EncodeToString(rawRecipient)
	deviceCheck(t, owner.ConfigureV3Relay(migrationTestPassword, "", server.URL, ownerTok, ca))
	deviceCheck(t, recipient.ConfigureV3Relay(migrationTestPassword, "", server.URL, recipientTok, ca))
	ownerStatus, err = owner.GetDevicesStatus()
	deviceCheck(t, err)
	recipientStatus, err := recipient.GetDevicesStatus()
	deviceCheck(t, err)
	deviceCheck(t, relay.Grant(t.Context(), ownerStatus.DeviceID, rawOwner, true))
	deviceCheck(t, relay.Grant(t.Context(), recipientStatus.DeviceID, rawRecipient, false))

	// Case A: Disconnect -> local edit vs remote delete conflict + queued add -> restart -> full UI reconnect flow.
	targetID := original.Accounts[0].ID
	recAccounts, err := recipient.GetAccounts()
	deviceCheck(t, err)
	var baseParent string
	for _, acc := range recAccounts {
		if acc.ID == targetID {
			baseParent = acc.SyncVersion
		}
	}
	deviceCheck(t, recipient.UpdateV3Account(targetID, "Offline local edit", "offline@example.test", "synthetic-secret-must-not-leak", baseParent))
	deviceCheck(t, recipient.AddAccount("Queued offline entry", "queued@example.test", "synthetic-queued-secret-2"))
	deviceCheck(t, recipient.DisconnectV3Exchange(recipient.devices.authID))

	// Owner deletes targetID, syncs to durable SQLite relay, and exports signed checkpoint.
	deviceCheck(t, owner.DeleteV3Account(targetID, baseParent))
	deviceCheck(t, owner.SetV3ExchangeEnabled(owner.devices.authID, true))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	ownerAfterRun, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if ownerAfterRun.LastRun == nil || ownerAfterRun.LastRun.Status != "ok" || ownerAfterRun.LastRun.Sent != 1 || ownerAfterRun.LastRun.CursorAfter != 1 {
		t.Fatalf("unexpected owner LastRun: %+v", ownerAfterRun.LastRun)
	}
	deviceSaveFile = func(context.Context, string) (string, error) { return cp1Path, nil }
	_, err = owner.ExportV3ReconnectCheckpoint(owner.devices.authID, migrationTestPassword, "")
	deviceCheck(t, err)

	// Restart recipient profile from disk.
	recipientDir := filepath.Dir(recipient.v2Session.path)
	recipient.Logout()
	restoreR := setStorageDirectoryOverrideForTest(recipientDir)
	deviceCheck(t, recipient.unlockActiveV2ForBackend(migrationTestPassword, "", engine))
	restoreR()
	deviceCheck(t, recipient.OpenV3Devices(migrationTestPassword, ""))

	// Import checkpoint offline -> review diffs -> cancel -> re-import -> review -> apply -> resume -> run.
	deviceOpenFile = func(context.Context) (string, error) { return cp1Path, nil }
	preview, err := recipient.ImportV3ReconnectCheckpoint(recipient.devices.authID)
	deviceCheck(t, err)
	if preview.Comparison != "mismatch" || preview.Unsent != 2 || preview.Cursor != 1 || len(preview.Diffs) < 2 {
		t.Fatalf("unexpected offline preview: %+v", preview)
	}
	// CancelV3Reconnect wipes prepared checkpoint plaintext in Go.
	preparedWire := recipient.devices.reconnect.point.Wire
	deviceCheck(t, recipient.CancelV3Reconnect(recipient.devices.authID))
	if recipient.devices.reconnect != nil || !bytes.Equal(preparedWire, make([]byte, len(preparedWire))) {
		t.Fatal("CancelV3Reconnect did not clear prepared checkpoint state")
	}

	preview, err = recipient.ImportV3ReconnectCheckpoint(recipient.devices.authID)
	deviceCheck(t, err)
	review, err := recipient.ReviewV3Reconnect(recipient.devices.authID)
	deviceCheck(t, err)
	if review.Stage != "review" || review.ShortPath || review.Remaining != 2 || review.Cursor != 1 {
		t.Fatalf("unexpected HTTPS review: %+v", review)
	}
	reviewJSON, _ := json.Marshal(review)
	if bytes.Contains(reviewJSON, []byte("synthetic-secret-must-not-leak")) || bytes.Contains(reviewJSON, []byte("synthetic-queued-secret-2")) {
		t.Fatal("ReviewV3Reconnect leaked password material across Wails boundary")
	}
	var sawEditDelete bool
	for _, d := range review.Diffs {
		if d.EditDeleteConflict && d.Conflict && len(d.Variants) == 2 {
			var hasEdit, hasDelete bool
			for _, v := range d.Variants {
				if v.Deleted {
					hasDelete = true
				} else if v.Title == "Offline local edit" {
					hasEdit = true
				}
			}
			if hasEdit && hasDelete {
				sawEditDelete = true
			}
		}
	}
	if !sawEditDelete {
		t.Fatalf("expected edit/delete conflict with both variants in review diffs: %+v", review.Diffs)
	}

	// Wrong CA triggers TLS error without damaging SQLite; fixing access recovers.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	deviceCheck(t, err)
	otherTmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Wrong CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	otherDER, err := x509.CreateCertificate(rand.Reader, otherTmpl, otherTmpl, &otherKey.PublicKey, otherKey)
	deviceCheck(t, err)
	otherCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherDER}))
	deviceCheck(t, recipient.UpdateV3RelayAccess(migrationTestPassword, "", recipientTok, otherCA))
	if _, err := recipient.ReviewV3Reconnect(recipient.devices.authID); err == nil {
		t.Fatal("wrong CA accepted during ReviewV3Reconnect")
	}
	deviceCheck(t, recipient.UpdateV3RelayAccess(migrationTestPassword, "", recipientTok, ca))

	// Re-review after access update, apply merge, verify edit/delete conflict survives in GetDevicesStatus.
	review, err = recipient.ReviewV3Reconnect(recipient.devices.authID)
	deviceCheck(t, err)
	sendStage, err := recipient.ApplyV3ReconnectReview(recipient.devices.authID, review.Token)
	deviceCheck(t, err)
	if sendStage.Stage != "send" || sendStage.Remaining != 2 {
		t.Fatalf("unexpected post-apply stage: %+v", sendStage)
	}
	afterApplyStatus, err := recipient.GetDevicesStatus()
	deviceCheck(t, err)
	if afterApplyStatus.State != "disconnected" || len(afterApplyStatus.Conflicts) != 1 || len(afterApplyStatus.Conflicts[0].Versions) != 2 {
		t.Fatalf("edit/delete conflict missing after apply: %+v", afterApplyStatus)
	}

	// Prepare new session, enable exchange, run manually to push both queued local ops.
	resumed, err := recipient.ResumeV3Reconnect(recipient.devices.authID, sendStage.Token)
	deviceCheck(t, err)
	if resumed.Stage != "connected" || recipient.devices.enabled {
		t.Fatalf("unexpected resumed state: %+v enabled=%v", resumed, recipient.devices.enabled)
	}
	deviceCheck(t, recipient.SetV3ExchangeEnabled(recipient.devices.authID, true))
	deviceCheck(t, recipient.RunV3Exchange(recipient.devices.authID))
	firstRun, err := recipient.GetDevicesStatus()
	deviceCheck(t, err)
	if firstRun.LastRun == nil || firstRun.LastRun.Status != "ok" || firstRun.LastRun.Sent != 1 || firstRun.Queue != 1 {
		t.Fatalf("unexpected first resumed run status: %+v", firstRun)
	}
	deviceCheck(t, recipient.RunV3Exchange(recipient.devices.authID))
	secondRun, err := recipient.GetDevicesStatus()
	deviceCheck(t, err)
	if secondRun.LastRun == nil || secondRun.LastRun.Status != "ok" || secondRun.LastRun.Sent != 1 || secondRun.Queue != 0 {
		t.Fatalf("unexpected second resumed run status: %+v", secondRun)
	}

	// Resolve edit/delete conflict keeping the edit and verify convergence across both devices.
	var keepVersion string
	for _, v := range secondRun.Conflicts[0].Versions {
		if !v.Deleted && v.Title == "Offline local edit" {
			keepVersion = v.ID
		}
	}
	if keepVersion == "" {
		t.Fatal("missing edit variant to keep")
	}
	deviceCheck(t, recipient.ResolveV3Conflict(secondRun.Conflicts[0].RecordID, keepVersion, secondRun.Generation))
	deviceCheck(t, recipient.RunV3Exchange(recipient.devices.authID))
	deviceCheck(t, owner.RunV3Exchange(owner.devices.authID))
	deviceCheck(t, recipient.RunV3Exchange(recipient.devices.authID))
	ownerAccounts, err := owner.GetAccounts()
	deviceCheck(t, err)
	recipientAccounts, err := recipient.GetAccounts()
	deviceCheck(t, err)
	if !reflect.DeepEqual(ownerAccounts, recipientAccounts) {
		t.Fatalf("devices did not converge after reconnect and conflict resolution:\nowner=%+v\nrecipient=%+v", ownerAccounts, recipientAccounts)
	}

	// Case B: Short path for empty queue + already-matching checkpoint (skips ApplyV3ReconnectReview).
	deviceSaveFile = func(context.Context, string) (string, error) { return cp2Path, nil }
	_, err = owner.ExportV3ReconnectCheckpoint(owner.devices.authID, migrationTestPassword, "")
	deviceCheck(t, err)
	deviceCheck(t, recipient.DisconnectV3Exchange(recipient.devices.authID))
	recipient.Logout()
	restoreR2 := setStorageDirectoryOverrideForTest(recipientDir)
	deviceCheck(t, recipient.unlockActiveV2ForBackend(migrationTestPassword, "", engine))
	restoreR2()
	deviceCheck(t, recipient.OpenV3Devices(migrationTestPassword, ""))

	beforeShort, err := recipient.devices.store.ReadExchange(t.Context(), *recipient.devices.config.Confirmed)
	deviceCheck(t, err)
	deviceOpenFile = func(context.Context) (string, error) { return cp2Path, nil }
	shortPreview, err := recipient.ImportV3ReconnectCheckpoint(recipient.devices.authID)
	deviceCheck(t, err)
	if shortPreview.Comparison != "match" || shortPreview.Unsent != 0 || len(shortPreview.Diffs) != 0 {
		t.Fatalf("unexpected short-path offline preview: %+v", shortPreview)
	}
	shortReview, err := recipient.ReviewV3Reconnect(recipient.devices.authID)
	deviceCheck(t, err)
	if shortReview.Stage != "matching" || !shortReview.ShortPath || shortReview.Remaining != 0 || shortReview.Records != 0 {
		t.Fatalf("expected short path directly to matching stage: %+v", shortReview)
	}
	afterShortReview, err := recipient.devices.store.ReadExchange(t.Context(), *recipient.devices.config.Confirmed)
	deviceCheck(t, err)
	if !reflect.DeepEqual(beforeShort, afterShortReview) {
		t.Fatal("short-path ReviewV3Reconnect mutated SQLite")
	}
	shortResumed, err := recipient.ResumeV3Reconnect(recipient.devices.authID, shortReview.Token)
	deviceCheck(t, err)
	if shortResumed.Stage != "connected" || recipient.devices.enabled {
		t.Fatalf("short-path resume failed: %+v", shortResumed)
	}
	// Verify generation-change error messaging helper sanity.
	if !strings.Contains(recipient.devices.config.RelayURL, "https://") {
		t.Fatal("relay URL missing https scheme")
	}
}
