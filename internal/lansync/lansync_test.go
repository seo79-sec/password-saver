package lansync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"password-saver/internal/syncpair"
	"password-saver/internal/syncrelay"
)

func TestLANHostPairingTwoSimultaneousInvitationsForeignDeviceAndRestart(t *testing.T) {
	var mu sync.Mutex
	now := time.Now()
	getNow := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	initial, controllerFP, ownerKeys, err := syncpair.NewSpace()
	if err != nil {
		t.Fatal(err)
	}
	defer ownerKeys.Close()
	m, err := syncpair.VerifySignedMembership(initial, controllerFP)
	if err != nil {
		t.Fatal(err)
	}
	ownerSigner := ownerKeys.DeviceSigningKey()
	defer clear(ownerSigner)

	dir := t.TempDir()
	discPort := 47991
	host, err := StartHost(HostOptions{
		Dir:           dir,
		HostIP:        "127.0.0.1",
		ListenPort:    0,
		DiscoveryPort: discPort,
		DeviceName:    "Owner-PC-Test",
		SpaceID:       m.Header.SpaceID,
		OwnerDeviceID: m.Header.OwnerID,
		OwnerKey:      ownerSigner,
		Now:           getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()

	// Verify discovery announcement contains ZERO keys, records, tokens, or full spaceID.
	rawAnn, err := MarshalAnnouncement(Announcement{
		DeviceName: host.DeviceName(),
		Host:       host.HostIP(),
		Port:       host.Port(),
		Mode:       "pairing",
		SpaceHint:  SpaceHint(m.Header.SpaceID),
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawAnn), hex.EncodeToString(m.Header.SpaceID[:])) ||
		strings.Contains(string(rawAnn), "BEGIN CERTIFICATE") {
		t.Fatalf("discovery announcement leaked sensitive data: %s", rawAnn)
	}

	// Create TWO simultaneous invitations on the same host.
	inv1, err := host.CreateInvitation([]byte(`{"inv":1}`), controllerFP)
	if err != nil {
		t.Fatal(err)
	}
	inv2, err := host.CreateInvitation([]byte(`{"inv":2}`), controllerFP)
	if err != nil {
		t.Fatal(err)
	}
	if inv1.Code == inv2.Code || inv1.ID == inv2.ID {
		t.Fatalf("two simultaneous invitations collided: %+v vs %+v", inv1, inv2)
	}

	// Discover via UDP on loopback!
	ctx := context.Background()
	peers, err := DiscoverPeers(ctx, discPort, 600*time.Millisecond)
	if err != nil || len(peers) == 0 {
		t.Fatalf("DiscoverPeers failed: peers=%+v err=%v", peers, err)
	}
	found := false
	for _, p := range peers {
		if p.Origin == host.Origin() && p.DeviceName == "Owner-PC-Test" {
			found = true
		}
	}
	if !found {
		t.Fatalf("host %s not found in discovered peers: %+v", host.Origin(), peers)
	}

	// Optional QR round-trip check.
	qr := QRInvitation{
		Version:    1,
		URL:        host.Origin(),
		Code:       inv1.Code,
		Controller: hex.EncodeToString(controllerFP[:]),
		CASHA256:   host.CASHA256(),
		ExpiresAt:  inv1.ExpiresAt,
	}
	parsedQR, err := ParseQRInvitation(qr.Encode(), getNow())
	if err != nil || parsedQR.Code != inv1.Code {
		t.Fatalf("ParseQRInvitation: %+v err=%v", parsedQR, err)
	}

	// Recipient 1 (legit) and Recipient 2 (foreign device) both look up inv1 and submit requests.
	lookup, err := LookupPairing(ctx, host.Origin(), inv1.Code, host.CASHA256())
	if err != nil || string(lookup.Invitation) != `{"inv":1}` || lookup.CASHA256 != host.CASHA256() {
		t.Fatalf("LookupPairing: %+v err=%v", lookup, err)
	}
	// Wrong QR CA pin must be rejected!
	if _, err := LookupPairing(ctx, host.Origin(), inv1.Code, strings.Repeat("0", 64)); err == nil {
		t.Fatal("mismatched CA pin must fail TLS verification")
	}

	rec1Wire, rec1FP, rec1Keys, err := syncpair.NewRequest(controllerFP, getNow())
	if err != nil {
		t.Fatal(err)
	}
	rec1FPHex := hex.EncodeToString(rec1FP[:])
	rec1Parsed, _, _ := syncpair.ParseRequest(rec1Wire, getNow())
	rec1ID := hex.EncodeToString(rec1Parsed.Header.DeviceID[:])
	rec1Seed, rec1Exch := rec1Keys.PrivateBytes()
	defer clear(rec1Seed)
	defer clear(rec1Exch)
	rec1Signer := ed25519.NewKeyFromSeed(rec1Seed)
	defer clear(rec1Signer)

	rec2Wire, rec2FP, rec2Keys, err := syncpair.NewRequest(controllerFP, getNow())
	if err != nil {
		t.Fatal(err)
	}
	rec2FPHex := hex.EncodeToString(rec2FP[:])
	rec2Seed, rec2Exch := rec2Keys.PrivateBytes()
	defer clear(rec2Seed)
	defer clear(rec2Exch)
	rec2Signer := ed25519.NewKeyFromSeed(rec2Seed)
	defer clear(rec2Signer)

	id1, vcode1, err := SubmitPairingRequest(ctx, host.Origin(), inv1.Code, lookup.CAPEM, "Laptop-Legit", rec1Wire)
	if err != nil || id1 != inv1.ID {
		t.Fatalf("SubmitPairingRequest rec1: %v", err)
	}
	_, _, err = SubmitPairingRequest(ctx, host.Origin(), inv1.Code, lookup.CAPEM, "Stranger-PC", rec2Wire)
	if err != nil {
		t.Fatalf("SubmitPairingRequest rec2: %v", err)
	}

	// Verification code computed independently on host must match recipient's code!
	st, err := host.InvitationStatus(inv1.ID)
	if err != nil || len(st.Candidates) != 2 {
		t.Fatalf("expected 2 candidates: %+v err=%v", st, err)
	}
	matchedCode := false
	for _, c := range st.Candidates {
		if c.Fingerprint == rec1FPHex && c.VerificationCode == vcode1 && c.DeviceName == "Laptop-Legit" {
			matchedCode = true
		}
	}
	if !matchedCode {
		t.Fatalf("verification code mismatch in candidate list: %+v vs %s", st.Candidates, vcode1)
	}

	// Claim before approval returns ErrPendingApproval.
	if _, err := ClaimPairing(ctx, host.Origin(), inv1.Code, inv1.ID, lookup.CAPEM, rec1FPHex, rec1Signer); !errors.Is(err, ErrPendingApproval) {
		t.Fatalf("expected ErrPendingApproval, got %v", err)
	}

	// Owner approves ONLY rec1 -> provisions tokens & closes simultaneous inv2!
	ansBytes := []byte("encrypted-hpke-answer-for-rec1")
	ownerTok, err := host.ApproveCandidate(ctx, inv1.ID, rec1FPHex, ansBytes, hex.EncodeToString(m.Header.OwnerID[:]), rec1ID)
	if err != nil || ownerTok == "" {
		t.Fatalf("ApproveCandidate: %v", err)
	}
	// Simultaneous inv2 must now be closed/expired!
	if _, err := LookupPairing(ctx, host.Origin(), inv2.Code, ""); !errors.Is(err, ErrInvitationExpired) {
		t.Fatalf("second simultaneous invitation must close after approval, got %v", err)
	}
	// Foreign device (rec2) cannot claim inv1!
	if _, err := ClaimPairing(ctx, host.Origin(), inv1.Code, inv1.ID, lookup.CAPEM, rec2FPHex, rec2Signer); !errors.Is(err, ErrUnauthorizedLAN) {
		t.Fatalf("foreign device claim must return ErrUnauthorizedLAN, got %v", err)
	}

	// Legit rec1 claims answer + token; exact retry by rec1 returns identical bytes & token.
	claim1, err := ClaimPairing(ctx, host.Origin(), inv1.Code, inv1.ID, lookup.CAPEM, rec1FPHex, rec1Signer)
	if err != nil || !bytes.Equal(claim1.Answer, ansBytes) || claim1.Token == "" || claim1.Token == ownerTok {
		t.Fatalf("ClaimPairing rec1: %+v err=%v", claim1, err)
	}
	claimRetry, err := ClaimPairing(ctx, host.Origin(), inv1.Code, inv1.ID, lookup.CAPEM, rec1FPHex, rec1Signer)
	if err != nil || !bytes.Equal(claimRetry.Answer, claim1.Answer) || claimRetry.Token != claim1.Token {
		t.Fatalf("exact retry mismatch: %+v err=%v", claimRetry, err)
	}

	// After 5m TTL, even rec1 retry is rejected with ErrInvitationExpired.
	advance(InvitationLifetime + time.Minute)
	if _, err := ClaimPairing(ctx, host.Origin(), inv1.Code, inv1.ID, lookup.CAPEM, rec1FPHex, rec1Signer); !errors.Is(err, ErrInvitationExpired) {
		t.Fatalf("expired invitation must return ErrInvitationExpired, got %v", err)
	}

	// Push an envelope via standard syncrelay.Client, stop host, restart on a NEW port (simulating IP/port change).
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(lookup.CAPEM))
	httpClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}},
	}
	ownerClient, err := syncrelay.NewClient(host.Origin(), ownerTok, httpClient)
	if err != nil {
		t.Fatal(err)
	}
	if cur, err := ownerClient.Push(ctx, []byte("lan-envelope-1")); err != nil || cur != 1 {
		t.Fatalf("owner push: %d %v", cur, err)
	}
	oldOrigin := host.Origin()
	host.Close()

	// Restart host from the same dir (reusing persistent CA + relay.sqlite) on a new ephemeral port.
	host2, err := StartHost(HostOptions{
		Dir:           dir,
		HostIP:        "127.0.0.1",
		ListenPort:    0,
		DiscoveryPort: -1,
		DeviceName:    "Owner-PC-Test",
		SpaceID:       m.Header.SpaceID,
		OwnerDeviceID: m.Header.OwnerID,
		OwnerKey:      ownerSigner,
		Now:           getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	defer host2.Close()
	if host2.Origin() == oldOrigin {
		t.Fatalf("expected new ephemeral port after restart")
	}

	// VerifyHostIdentity cryptographically confirms the SAME owner on the new address using pinned CA + OwnerSigningPub!
	ownerPub := ed25519.PublicKey(m.Header.Members[0].SigningPub[:])
	verifiedOrigin, err := VerifyHostIdentity(ctx, host2.Origin(), lookup.CAPEM, m.Header.SpaceID, m.Header.OwnerID, ownerPub)
	if err != nil || verifiedOrigin != host2.Origin() {
		t.Fatalf("VerifyHostIdentity on new address failed: %q err=%v", verifiedOrigin, err)
	}
	// Wrong owner pubkey MUST be rejected!
	wrongPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := VerifyHostIdentity(ctx, host2.Origin(), lookup.CAPEM, m.Header.SpaceID, m.Header.OwnerID, wrongPub); !errors.Is(err, ErrUnauthorizedLAN) {
		t.Fatalf("wrong owner key must fail VerifyHostIdentity, got %v", err)
	}

	// Recipient pulls persisted envelope from restarted host using pinned CA + original recipient token!
	recClient2, err := syncrelay.NewClient(host2.Origin(), claim1.Token, httpClient)
	if err != nil {
		t.Fatal(err)
	}
	entries, next, err := recClient2.Pull(ctx, 0, 10)
	if err != nil || next != 1 || len(entries) != 1 || string(entries[0].Wire) != "lan-envelope-1" {
		t.Fatalf("recipient pull after host restart failed: %+v next=%d err=%v", entries, next, err)
	}
}
