package syncrelay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestDurableSlowPostBodyDoesNotBlockConcurrentGetOrRevoke(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "relay.sqlite")
	relay, err := OpenDurable(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	ownerRaw := bytes.Repeat([]byte{0x11}, 32)
	peerRaw := bytes.Repeat([]byte{0x22}, 32)
	ownerID := "01000000000000000000000000000000"
	peerID := "02000000000000000000000000000000"
	if err := relay.Grant(t.Context(), ownerID, ownerRaw, true); err != nil {
		t.Fatal(err)
	}
	if err := relay.Grant(t.Context(), peerID, peerRaw, false); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(relay)
	defer server.Close()

	ownerToken := base64.RawURLEncoding.EncodeToString(ownerRaw)
	peerToken := base64.RawURLEncoding.EncodeToString(peerRaw)
	ownerClient, err := NewClient(server.URL, ownerToken, server.Client())
	if err != nil {
		t.Fatal(err)
	}

	// Start a stalled POST /v1/envelopes whose body pipe remains open.
	pr, pw := io.Pipe()
	slowReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/v1/envelopes", pr)
	if err != nil {
		t.Fatal(err)
	}
	slowReq.Header.Set("Authorization", "Bearer "+peerToken)
	slowReq.Header.Set("Content-Type", "application/octet-stream")
	slowDone := make(chan int, 1)
	go func() {
		resp, reqErr := server.Client().Do(slowReq)
		if reqErr != nil {
			slowDone <- 0
			return
		}
		resp.Body.Close()
		slowDone <- resp.StatusCode
	}()

	// Write a partial chunk so the server has completed auth pre-check and entered io.ReadAll.
	if _, err := pw.Write([]byte("partial-")); err != nil {
		t.Fatal(err)
	}

	// Concurrent GET must complete promptly without waiting on the slow POST.
	getCtx, getCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer getCancel()
	if _, next, err := ownerClient.Pull(getCtx, 0, 10); err != nil || next != 0 {
		t.Fatalf("concurrent GET blocked or failed: next=%d err=%v", next, err)
	}

	// Concurrent POST /v1/revoke must also succeed promptly and atomically reject
	// the stalled peer POST once its body finishes arriving.
	nextRaw := bytes.Repeat([]byte{0x33}, 32)
	transition := sha256.Sum256([]byte("transition-1"))
	nextHash := sha256.Sum256(nextRaw)
	revCtx, revCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer revCancel()
	if err := ownerClient.Revoke(revCtx, peerID, transition, nextHash); err != nil {
		t.Fatalf("concurrent revoke blocked or failed: %v", err)
	}

	_, _ = pw.Write([]byte("envelope"))
	_ = pw.Close()
	select {
	case code := <-slowDone:
		if code != http.StatusUnauthorized {
			t.Fatalf("stalled peer POST after revocation got HTTP %d, want 401", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stalled peer POST did not finish")
	}

	// Non-canonical uppercase hex in /v1/revoke is rejected with HTTP 400.
	nextClient, err := NewClient(server.URL, base64.RawURLEncoding.EncodeToString(nextRaw), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	upperID := "AA000000000000000000000000000000"
	err = nextClient.Revoke(t.Context(), upperID, transition, sha256.Sum256([]byte("next")))
	if err == nil || hex.EncodeToString(nextHash[:]) == "" {
		t.Fatal("expected uppercase device ID to be rejected")
	}
}
