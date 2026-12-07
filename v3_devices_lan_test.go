package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"password-saver/internal/lansync"
)

func setTestLANDiscoveryPort(t *testing.T, port int) {
	t.Helper()
	oldPort := lanDiscoveryPort
	oldTimeout := lanDiscoveryTimeout
	t.Cleanup(func() {
		lanDiscoveryPort = oldPort
		lanDiscoveryTimeout = oldTimeout
	})
	lanDiscoveryPort = port
	lanDiscoveryTimeout = 450 * time.Millisecond
}

func TestDevicesLANPairingBidirectionalOfflineAndIPChangeRebind(t *testing.T) {
	setTestLANDiscoveryPort(t, 47992)

	owner, ownerDir, ownerPass := newDeviceProfile(t, []Account{
		{ID: "lan-base-1", Title: "Base LAN|||Общие", Login: "base@lan.test", Password: "Synthetic-lan-base-1"},
	})
	rec, recDir, recPass := newDeviceProfile(t, nil)
	defer func() { owner.Logout(); rec.Logout() }()

	// 1. Owner selects LAN mode, prepares v3 workspace, opens LAN invitation on 127.0.0.1.
	restoreOwner := setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.SelectV3TransportMode("lan"))
	prev, err := owner.PrepareV3Devices(ownerPass, "")
	deviceCheck(t, err)
	deviceCheck(t, owner.ConfirmV3Devices(prev.Token, ownerPass, ""))
	inv, err := owner.CreateV3LANInvitation(ownerPass, "", "127.0.0.1")
	deviceCheck(t, err)
	if inv.Code == "" || !strings.HasPrefix(inv.QR, "data:image/png;base64,") || inv.QRText == "" {
		t.Fatalf("unexpected LAN invitation view: %+v", inv)
	}
	ownerSt, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if ownerSt.TransportMode != "lan" || ownerSt.LANStatus == nil || !ownerSt.LANStatus.HostRunning {
		t.Fatalf("expected running LAN host in status: %+v", ownerSt)
	}
	restoreOwner()

	// 2. Recipient discovers PC #1 over UDP, joins by short code (no camera, no manual IP/token/CA), submits request.
	restoreRec := setStorageDirectoryOverrideForTest(recDir)
	deviceCheck(t, rec.SelectV3TransportMode("lan"))
	peers, err := rec.DiscoverV3LANPeers()
	deviceCheck(t, err)
	discoveredOrigin := ""
	for _, p := range peers {
		if p.Origin == inv.Origin {
			discoveredOrigin = p.Origin
		}
	}
	if discoveredOrigin == "" {
		t.Fatalf("recipient failed to discover owner %s in %+v", inv.Origin, peers)
	}
	joinPreview, err := rec.JoinV3LANByCode(discoveredOrigin, inv.Code, "")
	deviceCheck(t, err)
	if joinPreview.OwnerFingerprint != ownerSt.Fingerprint {
		t.Fatalf("owner fingerprint mismatch: %s != %s", joinPreview.OwnerFingerprint, ownerSt.Fingerprint)
	}
	reqView, err := rec.SubmitV3LANRequest(recPass, "")
	deviceCheck(t, err)
	if reqView.VerificationCode == "" || len(reqView.RequestFingerprint) != 64 {
		t.Fatalf("unexpected LAN request view: %+v", reqView)
	}
	restoreRec()

	// 3. Owner sees recipient name + IDENTICAL verification code + 64-hex fingerprint, approves.
	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	invSt, err := owner.GetV3LANInvitationStatus(inv.ID)
	deviceCheck(t, err)
	if len(invSt.Candidates) != 1 || invSt.Candidates[0].VerificationCode != reqView.VerificationCode || invSt.Candidates[0].Fingerprint != reqView.RequestFingerprint {
		t.Fatalf("owner candidate mismatch: %+v vs %+v", invSt.Candidates, reqView)
	}
	deviceCheck(t, owner.ApproveV3LANDevice(ownerPass, "", inv.ID, reqView.RequestFingerprint))
	ownerReady, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if ownerReady.State != "ready" || ownerReady.TransportMode != "lan" || ownerReady.Enabled {
		t.Fatalf("expected ready disabled LAN owner: %+v", ownerReady)
	}
	restoreOwner()

	// 4. Recipient completes join without typing IP, token, or CA.
	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	deviceCheck(t, rec.CompleteV3LANJoin(recPass, "", ownerSt.Fingerprint))
	recReady, err := rec.GetDevicesStatus()
	deviceCheck(t, err)
	if recReady.State != "ready" || recReady.TransportMode != "lan" || recReady.Enabled {
		t.Fatalf("expected ready disabled LAN recipient: %+v", recReady)
	}
	recAccounts, err := rec.GetAccounts()
	deviceCheck(t, err)
	if len(recAccounts) != 1 || recAccounts[0].Title != "Base LAN|||Общие" {
		t.Fatalf("recipient initial snapshot mismatch: %+v", recAccounts)
	}
	restoreRec()

	// 5. Bidirectional exchange over LAN!
	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.AddAccount("Owner LAN Edit|||Работа", "owner@lan.test", "Synthetic-lan-owner-2"))
	deviceCheck(t, owner.SetV3ExchangeEnabled(ownerReady.SessionID, true))
	deviceCheck(t, owner.RunV3Exchange(ownerReady.SessionID))
	restoreOwner()

	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	deviceCheck(t, rec.SetV3ExchangeEnabled(recReady.SessionID, true))
	deviceCheck(t, rec.RunV3Exchange(recReady.SessionID))
	recAccounts, err = rec.GetAccounts()
	deviceCheck(t, err)
	if len(recAccounts) != 2 {
		t.Fatalf("recipient did not receive owner LAN edit: %+v", recAccounts)
	}
	deviceCheck(t, rec.AddAccount("Laptop LAN Edit|||Личное", "laptop@lan.test", "Synthetic-lan-rec-3"))
	deviceCheck(t, rec.RunV3Exchange(recReady.SessionID))
	restoreRec()

	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.RunV3Exchange(ownerReady.SessionID))
	ownerAccounts, err := owner.GetAccounts()
	deviceCheck(t, err)
	if len(ownerAccounts) != 3 {
		t.Fatalf("owner did not receive laptop LAN edit: %+v", ownerAccounts)
	}
	oldOwnerOrigin := ownerReady.RelayURL
	// 6. Owner shuts down (Logout closes embedded LAN host cleanly).
	owner.Logout()
	restoreOwner()

	// Verify old LAN host port is actually closed after Logout.
	hostPort := strings.TrimPrefix(oldOwnerOrigin, "https://")
	if conn, dialErr := net.DialTimeout("tcp4", hostPort, 300*time.Millisecond); dialErr == nil {
		conn.Close()
		t.Fatalf("embedded LAN host stayed listening after Logout on %s", hostPort)
	}

	// 7. While PC #1 is off, PC #2 adds an offline edit -> queue accumulates cleanly.
	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	deviceCheck(t, rec.AddAccount("Offline Laptop Edit|||Личное", "offline@lan.test", "Synthetic-lan-offline-4"))
	recBeforeRebind, err := rec.GetDevicesStatus()
	deviceCheck(t, err)
	if recBeforeRebind.Queue != 1 || recBeforeRebind.Cursor == 0 {
		t.Fatalf("expected offline queue=1 and nonzero cursor, got %+v", recBeforeRebind)
	}
	// RunV3Exchange while PC #1 is off fails cleanly without losing queue.
	if err := rec.RunV3Exchange(recBeforeRebind.SessionID); err == nil {
		t.Fatal("expected RunV3Exchange error while LAN host is off")
	}
	restoreRec()

	// 8. PC #1 restarts, opens v3 workspace (verifying lan-relay/ passes strict directory validation!),
	// and starts LAN host on a NEW ephemeral port (simulating DHCP IP/port change).
	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.unlockActiveV2ForBackend(ownerPass, "", owner.v2Engine))
	deviceCheck(t, owner.OpenV3Devices(ownerPass, ""))
	hostView, err := owner.StartV3LANHost(ownerPass, "", "127.0.0.1")
	deviceCheck(t, err)
	if !hostView.Running || hostView.Origin == oldOwnerOrigin {
		t.Fatalf("expected restarted LAN host on new origin: old=%s new=%+v", oldOwnerOrigin, hostView)
	}
	ownerRestartedSt, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	restoreOwner()

	// 9. Start a ROGUE LAN host with a foreign Ed25519 key and confirm RefreshV3LANPeerAddress REJECTS it!
	_, rogueKey, _ := ed25519.GenerateKey(rand.Reader)
	var rogueSpace, rogueOwner [16]byte
	rand.Read(rogueSpace[:])
	rand.Read(rogueOwner[:])
	rogueHost, err := lansync.StartHost(lansync.HostOptions{
		Dir:           t.TempDir(),
		HostIP:        "127.0.0.1",
		ListenPort:    0,
		DiscoveryPort: -1,
		DeviceName:    "Rogue-PC",
		SpaceID:       rogueSpace,
		OwnerDeviceID: rogueOwner,
		OwnerKey:      rogueKey,
	})
	deviceCheck(t, err)
	defer rogueHost.Close()

	restoreRec = setStorageDirectoryOverrideForTest(recDir)
	if _, err := rec.RefreshV3LANPeerAddress(rogueHost.Origin()); err == nil {
		t.Fatal("rogue LAN host with foreign key MUST be rejected by RefreshV3LANPeerAddress")
	}

	// 10. Recipient discovers restarted PC #1, verifies Ed25519 signature + pinned CA, rebinds keeping cursor & queue!
	reboundOrigin, err := rec.RefreshV3LANPeerAddress("")
	deviceCheck(t, err)
	if reboundOrigin != hostView.Origin {
		t.Fatalf("expected rebound origin %s, got %s", hostView.Origin, reboundOrigin)
	}
	recAfterRebind, err := rec.GetDevicesStatus()
	deviceCheck(t, err)
	if recAfterRebind.Cursor != recBeforeRebind.Cursor || recAfterRebind.Queue != 1 || recAfterRebind.Enabled {
		t.Fatalf("rebind must preserve cursor=%d queue=1 and reset enabled=false, got %+v", recBeforeRebind.Cursor, recAfterRebind)
	}

	// 11. Recipient enables exchange & delivers queued offline edit; Owner receives all 4 records!
	deviceCheck(t, rec.SetV3ExchangeEnabled(recAfterRebind.SessionID, true))
	deviceCheck(t, rec.RunV3Exchange(recAfterRebind.SessionID))
	recFinal, err := rec.GetDevicesStatus()
	deviceCheck(t, err)
	if recFinal.Queue != 0 {
		t.Fatalf("expected queue=0 after delivery, got %+v", recFinal)
	}
	restoreRec()

	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.SetV3ExchangeEnabled(ownerRestartedSt.SessionID, true))
	deviceCheck(t, owner.RunV3Exchange(ownerRestartedSt.SessionID))
	ownerFinalAccounts, err := owner.GetAccounts()
	deviceCheck(t, err)
	if len(ownerFinalAccounts) != 4 {
		t.Fatalf("owner expected 4 accounts after offline LAN delivery, got %d: %+v", len(ownerFinalAccounts), ownerFinalAccounts)
	}
	restoreOwner()
}

func TestDevicesLANQRJoinForeignDeviceRejectionAndCancel(t *testing.T) {
	setTestLANDiscoveryPort(t, 47993)

	owner, ownerDir, ownerPass := newDeviceProfile(t, []Account{
		{ID: "qr-1", Title: "QR Base|||Общие", Login: "qr@lan.test", Password: "Synthetic-qr-pass-1"},
	})
	recLegit, rec1Dir, rec1Pass := newDeviceProfile(t, nil)
	recForeign, rec2Dir, rec2Pass := newDeviceProfile(t, nil)
	defer func() { owner.Logout(); recLegit.Logout(); recForeign.Logout() }()

	restoreOwner := setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.SelectV3TransportMode("lan"))
	prev, err := owner.PrepareV3Devices(ownerPass, "")
	deviceCheck(t, err)
	deviceCheck(t, owner.ConfirmV3Devices(prev.Token, ownerPass, ""))
	inv1, err := owner.CreateV3LANInvitation(ownerPass, "", "127.0.0.1")
	deviceCheck(t, err)
	// Cancel inv1 and verify lookup fails cleanly.
	deviceCheck(t, owner.CancelV3LANInvitation(inv1.ID))
	inv2, err := owner.CreateV3LANInvitation(ownerPass, "", "127.0.0.1")
	deviceCheck(t, err)
	ownerSt, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	restoreOwner()

	// Legit joins via QR text path!
	restoreRec1 := setStorageDirectoryOverrideForTest(rec1Dir)
	if _, err := recLegit.JoinV3LANByCode("", "", inv1.QRText); !errors.Is(err, lansync.ErrInvitationExpired) && !errors.Is(err, lansync.ErrInvitationNotFound) {
		t.Fatalf("cancelled invitation must fail as expired/not-found, got %v", err)
	}
	_, err = recLegit.JoinV3LANByCode("", "", inv2.QRText)
	deviceCheck(t, err)
	req1, err := recLegit.SubmitV3LANRequest(rec1Pass, "")
	deviceCheck(t, err)
	restoreRec1()

	// Foreign device ALSO submits a request to the same invitation.
	restoreRec2 := setStorageDirectoryOverrideForTest(rec2Dir)
	_, err = recForeign.JoinV3LANByCode(inv2.Origin, inv2.Code, "")
	deviceCheck(t, err)
	_, err = recForeign.SubmitV3LANRequest(rec2Pass, "")
	deviceCheck(t, err)
	restoreRec2()

	// Owner approves ONLY recLegit.
	restoreOwner = setStorageDirectoryOverrideForTest(ownerDir)
	deviceCheck(t, owner.ApproveV3LANDevice(ownerPass, "", inv2.ID, req1.RequestFingerprint))
	restoreOwner()

	// Foreign device MUST be rejected with ErrUnauthorizedLAN!
	restoreRec2 = setStorageDirectoryOverrideForTest(rec2Dir)
	if err := recForeign.CompleteV3LANJoin(rec2Pass, "", ownerSt.Fingerprint); !errors.Is(err, lansync.ErrUnauthorizedLAN) {
		t.Fatalf("foreign device claim must fail with ErrUnauthorizedLAN, got %v", err)
	}
	restoreRec2()

	// Legit device succeeds.
	restoreRec1 = setStorageDirectoryOverrideForTest(rec1Dir)
	deviceCheck(t, recLegit.CompleteV3LANJoin(rec1Pass, "", ownerSt.Fingerprint))
	restoreRec1()
}

func TestDevicesLANDiagnosticsReturnsIsolationCauseAndFallbacksWithoutAutoSwitch(t *testing.T) {
	setTestLANDiscoveryPort(t, 47994)

	app, dir, _ := newDeviceProfile(t, nil)
	defer app.Logout()

	restore := setStorageDirectoryOverrideForTest(dir)
	defer restore()

	deviceCheck(t, app.SelectV3TransportMode("lan"))
	diag, err := app.DiagnoseV3LAN()
	deviceCheck(t, err)
	if diag.OK || !diag.CanRetry || len(diag.FallbackModes) == 0 || diag.FallbackModes[0] != "private" {
		t.Fatalf("expected non-OK LAN diagnostic with retry and private fallback: %+v", diag)
	}
	if diag.Category != "client-isolated" && diag.Category != "no-local-network" {
		t.Fatalf("unexpected diagnostic category: %+v", diag)
	}
	// Verify DiagnoseV3LAN NEVER auto-switched the selected transport mode!
	st, err := app.GetDevicesStatus()
	deviceCheck(t, err)
	if st.TransportMode != "lan" {
		t.Fatalf("DiagnoseV3LAN must never auto-switch transport mode, got %s", st.TransportMode)
	}
}
