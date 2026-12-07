package syncrelay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func newTestEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func startManagedTestServer(t *testing.T, dbPath string, opts ManagedOptions) (*ManagedRelay, *httptest.Server, *ManagedClient) {
	t.Helper()
	relay, err := OpenManaged(dbPath, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(relay)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	mc, err := NewManagedClient(srv.URL, srv.Client())
	if err != nil {
		srv.Close()
		relay.Close()
		t.Fatal(err)
	}
	return relay, srv, mc
}

func TestManagedRelayPairingSingleUseExpiryLimitsAndRevoke(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "managed.sqlite")
	relay, srv, mc := startManagedTestServer(t, dbPath, ManagedOptions{
		MaxSpaces:               1,
		PairingTTL:              10 * time.Minute,
		MaxOpenPairingsPerSpace: 2,
		Now:                     getNow,
	})
	defer func() {
		srv.Close()
		relay.Close()
	}()

	ctx := context.Background()
	spaceA := "11111111111111111111111111111111"
	ownerA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	recA := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	ownerKeyA := newTestEd25519(t)
	recKeyA := newTestEd25519(t)
	strangerKey := newTestEd25519(t)

	// 1. Create pairing slot; second space must be rejected when MaxSpaces=1.
	slot1, err := mc.CreatePairing(ctx, spaceA, ownerA, ownerKeyA, []byte(`{"inv":1}`), getNow())
	if err != nil || slot1.Code == "" {
		t.Fatalf("CreatePairing: %v", err)
	}
	spaceB := "22222222222222222222222222222222"
	ownerB := "cccccccccccccccccccccccccccccccc"
	ownerKeyB := newTestEd25519(t)
	if _, err := mc.CreatePairing(ctx, spaceB, ownerB, ownerKeyB, []byte(`{"inv":2}`), getNow()); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded for second space with MaxSpaces=1, got %v", err)
	}

	// 2. Active open pairing limit per space (2 max).
	slot2, err := mc.CreatePairing(ctx, spaceA, ownerA, ownerKeyA, []byte(`{"inv":1}`), getNow())
	if err != nil {
		t.Fatalf("second pairing: %v", err)
	}
	if _, err := mc.CreatePairing(ctx, spaceA, ownerA, ownerKeyA, []byte(`{"inv":1}`), getNow()); !errors.Is(err, ErrPairingRateLimited) {
		t.Fatalf("expected ErrPairingRateLimited for 3rd open pairing, got %v", err)
	}

	// Cancel slot2 so it cannot be looked up.
	if err := mc.CancelPairing(ctx, slot2.Code, ownerA, strangerKey, getNow()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("stranger cancel must fail unauthorized, got %v", err)
	}
	if err := mc.CancelPairing(ctx, slot2.Code, ownerA, ownerKeyA, getNow()); err != nil {
		t.Fatalf("owner cancel: %v", err)
	}
	if _, err := mc.LookupPairing(ctx, slot2.Code); !errors.Is(err, ErrPairingUsed) {
		t.Fatalf("cancelled pairing lookup must fail, got %v", err)
	}

	// 3. Lookup & submit request on slot1; second submit must fail (single-use).
	lookup, err := mc.LookupPairing(ctx, slot1.Code)
	if err != nil || string(lookup.Invitation) != `{"inv":1}` {
		t.Fatalf("LookupPairing: %v", err)
	}
	reqBytes := []byte("signed-cbor-request-payload")
	if err := mc.SubmitPairingRequest(ctx, slot1.Code, recA, recKeyA, reqBytes, getNow()); err != nil {
		t.Fatalf("SubmitPairingRequest: %v", err)
	}
	if err := mc.SubmitPairingRequest(ctx, slot1.Code, recA, recKeyA, reqBytes, getNow()); !errors.Is(err, ErrPairingUsed) {
		t.Fatalf("duplicate submit must fail with ErrPairingUsed, got %v", err)
	}
	if _, err := mc.LookupPairing(ctx, slot1.Code); !errors.Is(err, ErrPairingUsed) {
		t.Fatalf("lookup after submit must fail with ErrPairingUsed, got %v", err)
	}

	// Claim BEFORE owner approval must fail!
	if _, err := mc.ClaimPairing(ctx, slot1.Code, recA, recKeyA, getNow()); !errors.Is(err, ErrPairingNotApproved) {
		t.Fatalf("claim before approve must fail ErrPairingNotApproved, got %v", err)
	}

	// Stranger cannot read owner status or approve.
	if _, err := mc.PairingStatus(ctx, slot1.Code, ownerA, strangerKey, getNow()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("stranger status must fail unauthorized, got %v", err)
	}
	st, err := mc.PairingStatus(ctx, slot1.Code, ownerA, ownerKeyA, getNow())
	if err != nil || st.State != "requested" || !bytes.Equal(st.Request, reqBytes) {
		t.Fatalf("PairingStatus: %+v err=%v", st, err)
	}

	// 4. Owner approves & receives owner token; recipient claims single-use answer + recipient token.
	ansBytes := []byte("hpke-encrypted-signed-answer")
	if _, err := mc.ApprovePairing(ctx, slot1.Code, spaceA, ownerA, recA, strangerKey, ansBytes, getNow()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("stranger approve must fail unauthorized, got %v", err)
	}
	ownerTok, err := mc.ApprovePairing(ctx, slot1.Code, spaceA, ownerA, recA, ownerKeyA, ansBytes, getNow())
	if err != nil || ownerTok == "" {
		t.Fatalf("ApprovePairing: %v", err)
	}
	// Stranger cannot claim recipient token.
	if _, err := mc.ClaimPairing(ctx, slot1.Code, recA, strangerKey, getNow()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("stranger claim must fail unauthorized, got %v", err)
	}
	claim, err := mc.ClaimPairing(ctx, slot1.Code, recA, recKeyA, getNow())
	if err != nil || !bytes.Equal(claim.Answer, ansBytes) || claim.Token == "" || claim.Token == ownerTok {
		t.Fatalf("ClaimPairing: %+v err=%v", claim, err)
	}
	// Second claim must fail (single-use!).
	if _, err := mc.ClaimPairing(ctx, slot1.Code, recA, recKeyA, getNow()); !errors.Is(err, ErrPairingExpired) {
		t.Fatalf("second claim must fail ErrPairingExpired, got %v", err)
	}

	// 5. Exchange envelopes using standard syncrelay.Client with issued per-device tokens!
	ownerClient, err := NewClient(srv.URL, ownerTok, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	recClient, err := NewClient(srv.URL, claim.Token, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	cur, err := ownerClient.Push(ctx, []byte("envelope-1"))
	if err != nil || cur != 1 {
		t.Fatalf("owner push: cur=%d err=%v", cur, err)
	}
	entries, next, err := recClient.Pull(ctx, 0, 10)
	if err != nil || next != 1 || len(entries) != 1 || string(entries[0].Wire) != "envelope-1" {
		t.Fatalf("rec pull: %+v next=%d err=%v", entries, next, err)
	}

	// 6. Expiry check: create slot, advance past 10m TTL -> expired.
	slotExp, err := mc.CreatePairing(ctx, spaceA, ownerA, ownerKeyA, []byte(`{"inv":3}`), getNow())
	if err != nil {
		t.Fatal(err)
	}
	advance(11 * time.Minute)
	if _, err := mc.LookupPairing(ctx, slotExp.Code); !errors.Is(err, ErrPairingExpired) {
		t.Fatalf("expected ErrPairingExpired, got %v", err)
	}

	// 7. Revocation rotates owner token, rejects recipient, archives log.
	nextOwnerTok, nextHash, err := generateBearerToken()
	if err != nil {
		t.Fatal(err)
	}
	transition := sha256.Sum256([]byte("removal-checkpoint"))
	if err := ownerClient.Revoke(ctx, recA, transition, nextHash); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, _, err := recClient.Pull(ctx, 0, 10); err == nil {
		t.Fatal("revoked recipient must be rejected")
	}
	if _, _, err := ownerClient.Pull(ctx, 0, 10); err == nil {
		t.Fatal("rotated old owner token must be rejected")
	}
	rotatedOwnerClient, err := NewClient(srv.URL, nextOwnerTok, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if entries, next, err := rotatedOwnerClient.Pull(ctx, 0, 10); err != nil || len(entries) != 0 || next != 0 {
		t.Fatalf("new epoch log must start empty: %+v next=%d err=%v", entries, next, err)
	}
	if cur, err := rotatedOwnerClient.Push(ctx, []byte("new-epoch-env")); err != nil || cur != 1 {
		t.Fatalf("new epoch push: cur=%d err=%v", cur, err)
	}

	// 8. Offline backup & restart survival.
	srv.Close()
	relay.Close()
	backupPath := filepath.Join(t.TempDir(), "managed-restored.sqlite")
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupPath, dbBytes, 0600); err != nil {
		t.Fatal(err)
	}
	relay2, srv2, _ := startManagedTestServer(t, backupPath, ManagedOptions{MaxSpaces: 1, Now: getNow})
	defer func() {
		srv2.Close()
		relay2.Close()
	}()
	reopenedOwner, err := NewClient(srv2.URL, nextOwnerTok, srv2.Client())
	if err != nil {
		t.Fatal(err)
	}
	reopenedRec, err := NewClient(srv2.URL, claim.Token, srv2.Client())
	if err != nil {
		t.Fatal(err)
	}
	if entries, next, err := reopenedOwner.Pull(ctx, 0, 10); err != nil || next != 1 || len(entries) != 1 || string(entries[0].Wire) != "new-epoch-env" {
		t.Fatalf("restored owner pull failed: %+v next=%d err=%v", entries, next, err)
	}
	if _, _, err := reopenedRec.Pull(ctx, 0, 10); err == nil {
		t.Fatal("revoked recipient must remain rejected after restore")
	}
}

func TestManagedRelayMultiSpaceAndOwnerIsolation(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "multi.sqlite")
	relay, srv, mc := startManagedTestServer(t, dbPath, ManagedOptions{MaxSpaces: 4})
	defer func() {
		srv.Close()
		relay.Close()
	}()

	ctx := context.Background()
	now := time.Now()
	spaceA, ownerA, recA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "11111111111111111111111111111111", "22222222222222222222222222222222"
	spaceB, ownerB, recB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "33333333333333333333333333333333", "44444444444444444444444444444444"
	keyA, keyB := newTestEd25519(t), newTestEd25519(t)

	provA, err := mc.ProvisionSpace(ctx, spaceA, ownerA, recA, keyA, now)
	if err != nil {
		t.Fatalf("provision A: %v", err)
	}
	provB, err := mc.ProvisionSpace(ctx, spaceB, ownerB, recB, keyB, now)
	if err != nil {
		t.Fatalf("provision B: %v", err)
	}

	// Owner B cannot hijack Space A!
	if _, err := mc.ProvisionSpace(ctx, spaceA, ownerB, "", keyB, now); !errors.Is(err, ErrSpaceOwnership) {
		t.Fatalf("cross-owner space hijack must return ErrSpaceOwnership, got %v", err)
	}
	if _, err := mc.CreatePairing(ctx, spaceA, ownerB, keyB, []byte(`{"evil":true}`), now); !errors.Is(err, ErrSpaceOwnership) {
		t.Fatalf("cross-owner pairing creation must return ErrSpaceOwnership, got %v", err)
	}

	clientA, _ := NewClient(srv.URL, provA.OwnerToken, srv.Client())
	clientB, _ := NewClient(srv.URL, provB.OwnerToken, srv.Client())
	peerB, _ := NewClient(srv.URL, provB.PeerToken, srv.Client())

	// Push identical wire bytes into both spaces: cursors stay isolated at 1 each.
	if c, err := clientA.Push(ctx, []byte("shared-bytes")); err != nil || c != 1 {
		t.Fatalf("push A: %d %v", c, err)
	}
	if c, err := clientB.Push(ctx, []byte("shared-bytes")); err != nil || c != 1 {
		t.Fatalf("push B: %d %v", c, err)
	}
	if c, err := clientA.Push(ctx, []byte("only-in-A")); err != nil || c != 2 {
		t.Fatalf("push A #2: %d %v", c, err)
	}

	// Space B cannot see Space A's envelopes.
	entriesB, nextB, err := peerB.Pull(ctx, 0, 10)
	if err != nil || nextB != 1 || len(entriesB) != 1 || string(entriesB[0].Wire) != "shared-bytes" {
		t.Fatalf("space B saw wrong envelopes: %+v next=%d err=%v", entriesB, nextB, err)
	}

	// Owner A cannot revoke Space B's recipient!
	_, nextHashA, _ := generateBearerToken()
	if err := clientA.Revoke(ctx, recB, sha256.Sum256([]byte("cross-revoke")), nextHashA); err == nil {
		t.Fatal("owner A must not revoke space B recipient")
	}
	// Space B peer still works!
	if _, _, err := peerB.Pull(ctx, 0, 10); err != nil {
		t.Fatalf("space B peer broken by failed cross-space revoke: %v", err)
	}

	// Owner A revoking its own recipient does NOT affect Space B!
	if err := clientA.Revoke(ctx, recA, sha256.Sum256([]byte("legit-revoke-a")), nextHashA); err != nil {
		t.Fatalf("owner A legit revoke failed: %v", err)
	}
	if entriesB, nextB, err := peerB.Pull(ctx, 0, 10); err != nil || nextB != 1 || len(entriesB) != 1 {
		t.Fatalf("space B log affected by space A revoke: %+v next=%d err=%v", entriesB, nextB, err)
	}

	// Reject non-TLS requests directly.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/envelopes?after=0&limit=1", nil)
	relay.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-TLS request, got %d", rec.Code)
	}
}
