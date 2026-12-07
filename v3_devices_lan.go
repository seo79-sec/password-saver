package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"password-saver/internal/lansync"
	"password-saver/internal/syncpair"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncsession"
)

var (
	lanDiscoveryPort    = lansync.DefaultDiscoveryPort
	lanHostListenPort   = 0
	lanDiscoveryTimeout = 1200 * time.Millisecond
)

type LANHostView struct {
	Running    bool   `json:"running"`
	Origin     string `json:"origin"`
	HostIP     string `json:"hostIP"`
	DeviceName string `json:"deviceName"`
}

type LANInvitationView struct {
	ID         string                     `json:"id"`
	Code       string                     `json:"code"`
	Origin     string                     `json:"origin"`
	DeviceName string                     `json:"deviceName"`
	QR         string                     `json:"qr"`
	QRText     string                     `json:"qrText"`
	ExpiresAt  int64                      `json:"expiresAt"`
	Expired    bool                       `json:"expired"`
	Approved   string                     `json:"approved,omitempty"`
	Claimed    bool                       `json:"claimed"`
	Candidates []lansync.PairingCandidate `json:"candidates"`
}

type LANJoinPreview struct {
	InvitationID     string `json:"invitationID"`
	HostOrigin       string `json:"hostOrigin"`
	HostDeviceName   string `json:"hostDeviceName"`
	OwnerFingerprint string `json:"ownerFingerprint"`
	ExpiresAt        int64  `json:"expiresAt"`
}

type LANJoinRequestView struct {
	RequestFingerprint string `json:"requestFingerprint"`
	VerificationCode   string `json:"verificationCode"`
	HostOrigin         string `json:"hostOrigin"`
	HostDeviceName     string `json:"hostDeviceName"`
}

type LANDiagnosticResult struct {
	OK              bool     `json:"ok"`
	Category        string   `json:"category"` // "ok" | "no-local-network" | "host-offline" | "client-isolated" | "tls-mismatch"
	Message         string   `json:"message"`
	Details         string   `json:"details,omitempty"`
	CanRetry        bool     `json:"canRetry"`
	FallbackModes   []string `json:"fallbackModes"`
	DiscoveredCount int      `json:"discoveredCount"`
}

type LANTransportStatus struct {
	IsHost                 bool               `json:"isHost"`
	HostRunning            bool               `json:"hostRunning"`
	HostOrigin             string             `json:"hostOrigin,omitempty"`
	HostIP                 string             `json:"hostIP,omitempty"`
	DeviceName             string             `json:"deviceName,omitempty"`
	ActiveInvitation       *LANInvitationView `json:"activeInvitation,omitempty"`
	JoinHostOrigin         string             `json:"joinHostOrigin,omitempty"`
	JoinHostDeviceName     string             `json:"joinHostDeviceName,omitempty"`
	JoinOwnerFingerprint   string             `json:"joinOwnerFingerprint,omitempty"`
	JoinVerificationCode   string             `json:"joinVerificationCode,omitempty"`
	JoinRequestFingerprint string             `json:"joinRequestFingerprint,omitempty"`
	JoinSubmitted          bool               `json:"joinSubmitted,omitempty"`
}

type lanJoinSession struct {
	hostOrigin         string
	code               string
	invitationID       string
	hostDeviceName     string
	caPEM              string
	caSHA256           string
	ownerFingerprint   string
	requestFingerprint string
	verificationCode   string
	expiresAt          int64
	submitted          bool
}

func localLANDeviceName() string {
	host, err := os.Hostname()
	if err != nil {
		return "Компьютер Windows"
	}
	return lansync.SanitizeDeviceName(host)
}

func localPrivateIPv4List() ([]string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	out := []string{}
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err != nil {
			continue
		}
		ip4 := ip.To4()
		if ip4 == nil || !ip4.IsPrivate() {
			continue
		}
		s := ip4.String()
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func isAllowedLocalLANBindIP(hostIP string) bool {
	if _, err := lansync.ValidateLocalIPv4(hostIP); err != nil {
		return false
	}
	if hostIP == "127.0.0.1" {
		return true
	}
	addrs, err := localPrivateIPv4List()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a == hostIP {
			return true
		}
	}
	return false
}

func (a *App) lanStatusLocked() *LANTransportStatus {
	st := &LANTransportStatus{
		DeviceName: localLANDeviceName(),
	}
	if a.devices != nil {
		d := a.devices
		st.IsHost = d.config.Role == "owner" || d.config.LANHost
		st.HostIP = d.config.LANHostIP
		if d.lanHost != nil {
			st.HostRunning = true
			st.HostOrigin = d.lanHost.Origin()
			st.HostIP = d.lanHost.HostIP()
			st.DeviceName = d.lanHost.DeviceName()
			if d.lanInvitation != nil {
				if live, err := d.lanHost.InvitationStatus(d.lanInvitation.ID); err == nil {
					copyInv := *d.lanInvitation
					copyInv.Expired = live.Expired
					copyInv.Approved = live.Approved
					copyInv.Claimed = live.Claimed
					copyInv.Candidates = append([]lansync.PairingCandidate(nil), live.Candidates...)
					st.ActiveInvitation = &copyInv
				}
			}
		}
	}
	if a.lanJoin != nil {
		st.JoinHostOrigin = a.lanJoin.hostOrigin
		st.JoinHostDeviceName = a.lanJoin.hostDeviceName
		st.JoinOwnerFingerprint = a.lanJoin.ownerFingerprint
		st.JoinVerificationCode = a.lanJoin.verificationCode
		st.JoinRequestFingerprint = a.lanJoin.requestFingerprint
		st.JoinSubmitted = a.lanJoin.submitted
	}
	return st
}

// ListV3LANAddresses lists this PC's active private IPv4 addresses for LAN sync binding.
func (a *App) ListV3LANAddresses() ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return nil, err
	}
	return localPrivateIPv4List()
}

func (a *App) ensureLANHostStartedLocked(d *deviceWorkspace, hostIP string) (*lansync.Host, error) {
	hostIP = strings.TrimSpace(hostIP)
	if hostIP == "" {
		if d.config.LANHostIP != "" && isAllowedLocalLANBindIP(d.config.LANHostIP) {
			hostIP = d.config.LANHostIP
		} else if addrs, err := localPrivateIPv4List(); err == nil && len(addrs) > 0 {
			hostIP = addrs[0]
		}
	}
	if !isAllowedLocalLANBindIP(hostIP) {
		return nil, errors.New("Выберите локальный IPv4-адрес этого компьютера")
	}
	if d.lanHost != nil {
		if d.lanHost.HostIP() == hostIP {
			return d.lanHost, nil
		}
		d.lanHost.Close()
		d.lanHost = nil
		d.lanInvitation = nil
	}
	membershipWire := d.config.Membership
	if len(membershipWire) == 0 {
		membershipWire = d.config.Initial
	}
	m, err := syncpair.VerifySignedMembership(membershipWire, d.config.Fingerprint)
	if err != nil {
		return nil, err
	}
	ownerKey := ed25519.NewKeyFromSeed(d.config.Seed)
	defer clear(ownerKey)

	lanDir := filepath.Join(d.dir, "lan-relay")
	if err := os.MkdirAll(lanDir, 0700); err != nil {
		return nil, err
	}
	if err := secureStorageDirectory(lanDir); err != nil {
		return nil, err
	}
	host, err := lansync.StartHost(lansync.HostOptions{
		Dir:           lanDir,
		HostIP:        hostIP,
		ListenPort:    lanHostListenPort,
		DiscoveryPort: lanDiscoveryPort,
		DeviceName:    localLANDeviceName(),
		SpaceID:       m.Header.SpaceID,
		OwnerDeviceID: m.Header.OwnerID,
		OwnerKey:      ownerKey,
	})
	if err != nil {
		return nil, err
	}
	d.lanHost = host
	d.config.LANHost = true
	d.config.LANHostIP = hostIP

	// If already confirmed in LAN mode, keep owner's exchange.sqlite bound to the
	// restarted host's origin while preserving exact cursor, SentSequence, and Journal.
	if d.config.Confirmed != nil && d.config.TransportMode == "lan" {
		newOrigin := host.Origin()
		oldBinding := d.config.Confirmed.Binding
		if oldBinding.RelayURL != newOrigin || d.config.CAPEM != host.CAPEM() {
			view, readErr := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
			if readErr != nil || view.State == nil {
				host.Close()
				d.lanHost = nil
				if readErr != nil {
					return nil, readErr
				}
				return nil, errDeviceWorkspaceClosed
			}
			newBinding := oldBinding
			newBinding.RelayURL = newOrigin
			if newBinding != oldBinding {
				if rebindErr := d.store.RebindRelay(context.Background(), oldBinding, newBinding, view.Generation, view.State.Cursor); rebindErr != nil {
					host.Close()
					d.lanHost = nil
					return nil, rebindErr
				}
			}
			oldURL, oldCA := d.config.RelayURL, d.config.CAPEM
			d.config.RelayURL = newOrigin
			d.config.CAPEM = host.CAPEM()
			d.config.Confirmed.Binding.RelayURL = newOrigin
			if saveErr := d.save(); saveErr != nil {
				if !errors.Is(saveErr, errVaultCommitUncertain) {
					if newBinding != oldBinding {
						_ = d.store.RebindRelay(context.Background(), newBinding, oldBinding, view.Generation+1, view.State.Cursor)
					}
					d.config.RelayURL = oldURL
					d.config.CAPEM = oldCA
					d.config.Confirmed.Binding.RelayURL = oldBinding.RelayURL
				}
				host.Close()
				d.lanHost = nil
				return nil, saveErr
			}
			if !view.State.Disconnected {
				if restErr := d.restoreSession(); restErr != nil {
					host.Close()
					d.lanHost = nil
					return nil, restErr
				}
			}
		}
	} else if d.config.Confirmed == nil {
		d.config.TransportMode = "lan"
		if saveErr := d.save(); saveErr != nil {
			host.Close()
			d.lanHost = nil
			return nil, saveErr
		}
	}
	return host, nil
}

// StartV3LANHost starts the embedded durable LAN transport on the chosen local
// IPv4 interface on explicit owner action.
func (a *App) StartV3LANHost(password, code, hostIP string) (LANHostView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		return LANHostView{}, err
	}
	d := a.devices
	if d == nil || d.config.Role != "owner" || d.config.Local {
		return LANHostView{}, errDeviceWorkspaceClosed
	}
	if d.config.Confirmed != nil && d.config.TransportMode != "lan" {
		return LANHostView{}, errors.New("Локальный транспорт запускается только в режиме «По локальной сети»")
	}
	host, err := a.ensureLANHostStartedLocked(d, hostIP)
	if err != nil {
		return LANHostView{}, err
	}
	return LANHostView{
		Running:    true,
		Origin:     host.Origin(),
		HostIP:     host.HostIP(),
		DeviceName: host.DeviceName(),
	}, nil
}

// StopV3LANHost cleanly stops the embedded LAN transport on this PC.
func (a *App) StopV3LANHost() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	if a.devices != nil && a.devices.lanHost != nil {
		a.devices.lanHost.Close()
		a.devices.lanHost = nil
		a.devices.lanInvitation = nil
	}
	return nil
}

// CreateV3LANInvitation starts the embedded LAN transport on hostIP (if not
// already running) and opens a 5-minute invitation with a short code and optional QR.
func (a *App) CreateV3LANInvitation(password, code, hostIP string) (LANInvitationView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		return LANInvitationView{}, err
	}
	d := a.devices
	if d == nil || d.config.Role != "owner" || d.config.Confirmed != nil || !bytes.Equal(d.config.Membership, d.config.Initial) || len(d.answer) > 0 {
		return LANInvitationView{}, errV3PairingState
	}
	host, err := a.ensureLANHostStartedLocked(d, hostIP)
	if err != nil {
		return LANInvitationView{}, err
	}
	invObj := deviceInvitation{
		Format:      "passwordsaver-device-invitation",
		Version:     1,
		Fingerprint: hex.EncodeToString(d.config.Fingerprint[:]),
		Membership:  d.config.Initial,
	}
	invWire, err := json.Marshal(invObj)
	if err == nil {
		_, err = parseDeviceInvitation(invWire)
	}
	if err != nil {
		return LANInvitationView{}, err
	}
	st, err := host.CreateInvitation(invWire, d.config.Fingerprint)
	if err != nil {
		return LANInvitationView{}, err
	}
	qrPayload := lansync.QRInvitation{
		Version:    1,
		URL:        host.Origin(),
		Code:       st.Code,
		Controller: invObj.Fingerprint,
		CASHA256:   host.CASHA256(),
		ExpiresAt:  st.ExpiresAt,
	}
	qrText := qrPayload.Encode()
	qrDataURL := ""
	if png, pngErr := qrcode.Encode(qrText, qrcode.Medium, 320); pngErr == nil {
		qrDataURL = "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	}
	view := LANInvitationView{
		ID:         st.ID,
		Code:       st.Code,
		Origin:     st.Origin,
		DeviceName: st.DeviceName,
		QR:         qrDataURL,
		QRText:     qrText,
		ExpiresAt:  st.ExpiresAt,
		Expired:    st.Expired,
		Approved:   st.Approved,
		Claimed:    st.Claimed,
		Candidates: st.Candidates,
	}
	d.lanInvitation = &view
	return view, nil
}

// GetV3LANInvitationStatus returns live candidate devices and verification codes
// for an active LAN invitation.
func (a *App) GetV3LANInvitationStatus(invitationID string) (LANInvitationView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return LANInvitationView{}, err
	}
	d := a.devices
	if d == nil || d.lanHost == nil {
		return LANInvitationView{}, lansync.ErrInvitationNotFound
	}
	if invitationID == "" && d.lanInvitation != nil {
		invitationID = d.lanInvitation.ID
	}
	st, err := d.lanHost.InvitationStatus(invitationID)
	if err != nil {
		return LANInvitationView{}, err
	}
	view := LANInvitationView{
		ID:         st.ID,
		Code:       st.Code,
		Origin:     st.Origin,
		DeviceName: st.DeviceName,
		ExpiresAt:  st.ExpiresAt,
		Expired:    st.Expired,
		Approved:   st.Approved,
		Claimed:    st.Claimed,
		Candidates: st.Candidates,
	}
	if d.lanInvitation != nil && d.lanInvitation.ID == st.ID {
		view.QR = d.lanInvitation.QR
		view.QRText = d.lanInvitation.QRText
		copyView := view
		d.lanInvitation = &copyView
	}
	return view, nil
}

// CancelV3LANInvitation cancels an active LAN invitation immediately.
func (a *App) CancelV3LANInvitation(invitationID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	d := a.devices
	if d == nil || d.lanHost == nil {
		return nil
	}
	if invitationID == "" && d.lanInvitation != nil {
		invitationID = d.lanInvitation.ID
	}
	if invitationID != "" {
		d.lanHost.CancelInvitation(invitationID)
	}
	if d.lanInvitation != nil && d.lanInvitation.ID == invitationID {
		d.lanInvitation = nil
	}
	return nil
}

// ApproveV3LANDevice verifies the selected candidate's signed request, issues the
// HPKE-encrypted answer, auto-provisions distinct per-device tokens on the embedded
// durable SQLite relay, and binds the owner workspace with zero manual relay inputs.
func (a *App) ApproveV3LANDevice(password, code, invitationID, requestFingerprint string) error {
	fp, err := deviceFingerprint(requestFingerprint)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		return err
	}
	d := a.devices
	if d == nil || d.config.Role != "owner" || d.config.Confirmed != nil || d.lanHost == nil {
		return errV3PairingState
	}
	if invitationID == "" && d.lanInvitation != nil {
		invitationID = d.lanInvitation.ID
	}
	reqWire, recipientDeviceID, err := d.lanHost.CandidateRequest(invitationID, requestFingerprint)
	if err != nil {
		return err
	}
	parsed, actualFP, err := syncpair.ParseRequest(reqWire, time.Now())
	if err != nil {
		return err
	}
	if actualFP != fp || parsed.Header.ControllerFingerprint != d.config.Fingerprint {
		return errV3PairingFingerprint
	}
	initial, err := syncpair.VerifySignedMembership(d.config.Initial, d.config.Fingerprint)
	if err != nil {
		return err
	}
	ownerDeviceID := hex.EncodeToString(initial.Header.OwnerID[:])

	d.request = bytes.Clone(reqWire)
	d.config.Request = bytes.Clone(reqWire)
	if err := a.prepareV3DeviceAnswerLocked(d, password, fp); err != nil {
		return err
	}
	ownerToken, err := d.lanHost.ApproveCandidate(context.Background(), invitationID, requestFingerprint, d.answer, ownerDeviceID, recipientDeviceID)
	if err != nil {
		return err
	}
	if err := a.finalizeV3RelayLocked(password, "lan", d.lanHost.Origin(), ownerToken, d.lanHost.CAPEM()); err != nil {
		return err
	}
	return nil
}

// DiscoverV3LANPeers searches the local network for PasswordSaver LAN hosts using
// non-secret UDP discovery packets (no keys, certs, tokens, or records).
func (a *App) DiscoverV3LANPeers() ([]lansync.DiscoveredPeer, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	selfOrigin := ""
	if a.devices != nil && a.devices.lanHost != nil {
		selfOrigin = a.devices.lanHost.Origin()
	}
	port := lanDiscoveryPort
	timeout := lanDiscoveryTimeout
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), timeout+500*time.Millisecond)
	defer cancel()
	peers, err := lansync.DiscoverPeers(ctx, port, timeout)
	if err != nil {
		return nil, err
	}
	out := make([]lansync.DiscoveredPeer, 0, len(peers))
	for _, p := range peers {
		if selfOrigin != "" && p.Origin == selfOrigin {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// JoinV3LANByCode connects to a discovered LAN host (or optional QR payload),
// fetches and cryptographically verifies the signed owner invitation.
func (a *App) JoinV3LANByCode(hostOrigin, shortCode, qrText string) (LANJoinPreview, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return LANJoinPreview{}, err
	}
	if a.devices != nil || a.deviceWorkspaceExistsLocked() || len(a.vault.Accounts) != 0 {
		a.mu.Unlock()
		return LANJoinPreview{}, errors.New("Для подключения нужен пустой локальный профиль. Сначала сохраните зашифрованный экспорт существующих записей")
	}
	a.mu.Unlock()

	expectedCASHA := ""
	expectedController := ""
	if strings.TrimSpace(qrText) != "" {
		qr, err := lansync.ParseQRInvitation(qrText, time.Now())
		if err != nil {
			return LANJoinPreview{}, err
		}
		hostOrigin = qr.URL
		shortCode = qr.Code
		expectedCASHA = qr.CASHA256
		expectedController = qr.Controller
	}
	if strings.TrimSpace(hostOrigin) == "" {
		return LANJoinPreview{}, errors.New("Выберите компьютер в локальной сети или вставьте данные QR-приглашения")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	lookup, err := lansync.LookupPairing(ctx, hostOrigin, shortCode, expectedCASHA)
	if err != nil {
		return LANJoinPreview{}, err
	}
	inv, err := parseDeviceInvitation(lookup.Invitation)
	if err != nil {
		return LANJoinPreview{}, err
	}
	if expectedController != "" && inv.Fingerprint != expectedController {
		return LANJoinPreview{}, errV3PairingFingerprint
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return LANJoinPreview{}, err
	}
	if a.devices != nil || a.deviceWorkspaceExistsLocked() || len(a.vault.Accounts) != 0 {
		return LANJoinPreview{}, errors.New("Для подключения нужен пустой локальный профиль")
	}
	if err := a.updateVault(func(v *Vault) {
		v.DeviceSetupRole = "recipient"
		v.DeviceTransportMode = "lan"
		v.DeviceInvitation = append([]byte(nil), lookup.Invitation...)
	}); err != nil {
		return LANJoinPreview{}, err
	}
	a.lanJoin = &lanJoinSession{
		hostOrigin:       strings.TrimSpace(hostOrigin),
		code:             strings.TrimSpace(shortCode),
		invitationID:     lookup.ID,
		hostDeviceName:   lookup.DeviceName,
		caPEM:            lookup.CAPEM,
		caSHA256:         lookup.CASHA256,
		ownerFingerprint: inv.Fingerprint,
		expiresAt:        lookup.ExpiresAt,
	}
	return LANJoinPreview{
		InvitationID:     lookup.ID,
		HostOrigin:       a.lanJoin.hostOrigin,
		HostDeviceName:   lookup.DeviceName,
		OwnerFingerprint: inv.Fingerprint,
		ExpiresAt:        lookup.ExpiresAt,
	}, nil
}

// SubmitV3LANRequest creates the recipient's signed syncpair.Request and submits
// it to the LAN host over TLS 1.3 pinned to the invitation CA, returning the
// out-of-band verification code to compare with PC #1.
func (a *App) SubmitV3LANRequest(password, code string) (LANJoinRequestView, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return LANJoinRequestView{}, err
	}
	if a.lanJoin == nil {
		a.mu.Unlock()
		return LANJoinRequestView{}, errors.New("Сначала найдите приглашение основного ПК по коду")
	}
	joinCopy := *a.lanJoin
	alreadyCreated := a.devices != nil && a.devices.config.Role == "recipient" && a.devices.config.Confirmed == nil && len(a.devices.request) > 0
	a.mu.Unlock()

	var reqFP string
	if !alreadyCreated {
		var err error
		reqFP, err = a.BeginV3DeviceRequest(password, code, joinCopy.ownerFingerprint)
		if err != nil {
			return LANJoinRequestView{}, err
		}
	} else {
		a.mu.Lock()
		if err := a.deviceAuthLocked(password, code); err != nil {
			a.mu.Unlock()
			return LANJoinRequestView{}, err
		}
		h := sha256.Sum256(a.devices.request)
		reqFP = hex.EncodeToString(h[:])
		a.mu.Unlock()
	}

	a.mu.Lock()
	d := a.devices
	if d == nil || d.config.Role != "recipient" || len(d.request) == 0 || a.lanJoin == nil {
		a.mu.Unlock()
		return LANJoinRequestView{}, errV3PairingState
	}
	reqWire := bytes.Clone(d.request)
	a.mu.Unlock()
	defer clear(reqWire)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	invID, vcode, err := lansync.SubmitPairingRequest(ctx, joinCopy.hostOrigin, joinCopy.code, joinCopy.caPEM, localLANDeviceName(), reqWire)
	if err != nil {
		return LANJoinRequestView{}, err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() || a.lanJoin == nil {
		return LANJoinRequestView{}, ErrVaultSessionClosed
	}
	a.lanJoin.invitationID = invID
	a.lanJoin.requestFingerprint = reqFP
	a.lanJoin.verificationCode = vcode
	a.lanJoin.submitted = true
	return LANJoinRequestView{
		RequestFingerprint: reqFP,
		VerificationCode:   vcode,
		HostOrigin:         a.lanJoin.hostOrigin,
		HostDeviceName:     a.lanJoin.hostDeviceName,
	}, nil
}

// CompleteV3LANJoin claims the owner's HPKE answer and recipient token via a
// signed challenge, verifies the cryptographic answer, and binds the recipient
// workspace to the LAN host with zero manual relay inputs.
func (a *App) CompleteV3LANJoin(password, code, ownerFingerprint string) error {
	fp, err := deviceFingerprint(ownerFingerprint)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		a.mu.Unlock()
		return err
	}
	d := a.devices
	if d == nil || d.config.Role != "recipient" || d.config.Confirmed != nil || fp != d.config.Fingerprint || a.lanJoin == nil || !a.lanJoin.submitted {
		a.mu.Unlock()
		return errV3PairingState
	}
	if d.adminCancel != nil {
		a.mu.Unlock()
		return syncsession.ErrRunInProgress
	}
	joinCopy := *a.lanJoin
	seedCopy := bytes.Clone(d.config.Seed)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	d.adminCancel = cancel
	a.mu.Unlock()

	defer func() {
		clear(seedCopy)
		cancel()
		a.mu.Lock()
		if a.devices == d {
			d.adminCancel = nil
		}
		a.mu.Unlock()
	}()

	signer := ed25519.NewKeyFromSeed(seedCopy)
	defer clear(signer)
	claim, err := lansync.ClaimPairing(ctx, joinCopy.hostOrigin, joinCopy.code, joinCopy.invitationID, joinCopy.caPEM, joinCopy.requestFingerprint, signer)
	if err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() || d.config.Confirmed != nil {
		return ErrVaultSessionClosed
	}
	profile, err := openV3PairingProfile(filepath.Join(d.dir, "pairing"), a.v2Session.engine)
	if err != nil {
		return err
	}
	profile.validateSnapshot = validateDeviceSnapshot
	if _, err := profile.acceptPairingAnswer(password, claim.Answer, fp, time.Now()); err != nil {
		return err
	}
	state, _, err := profile.read(password)
	if err != nil {
		return err
	}
	defer state.wipe()
	if state.Accepted == nil {
		return errV3PairingState
	}
	d.config.Membership = state.Accepted.Membership
	if err := d.save(); err != nil {
		return err
	}
	if err := a.finalizeV3RelayLocked(password, "lan", claim.RelayURL, claim.Token, claim.CAPEM); err != nil {
		return err
	}
	a.lanJoin = nil
	return nil
}

// RefreshV3LANPeerAddress locates the confirmed owner's LAN host after a DHCP
// IP or port change, cryptographically verifies the owner's Ed25519 identity
// signature over TLS 1.3 pinned to the stored CA, and rebinds exchange.sqlite
// while preserving exact cursor, SentSequence, and pending local queue.
func (a *App) RefreshV3LANPeerAddress(candidateOrigin string) (string, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return "", err
	}
	d := a.devices
	if d == nil || d.config.Confirmed == nil || d.config.Local || d.config.TransportMode != "lan" || d.config.LANHost {
		a.mu.Unlock()
		return "", errors.New("Обновление локального адреса доступно только на подключённом устройстве в режиме «По локальной сети»")
	}
	if d.adminCancel != nil {
		a.mu.Unlock()
		return "", syncsession.ErrRunInProgress
	}
	m, err := syncpair.VerifySignedMembership(d.config.Membership, d.config.Fingerprint)
	if err != nil {
		a.mu.Unlock()
		return "", err
	}
	var ownerPub ed25519.PublicKey
	for _, member := range m.Header.Members {
		if member.DeviceID == m.Header.OwnerID {
			ownerPub = append(ed25519.PublicKey(nil), member.SigningPub[:]...)
			break
		}
	}
	if len(ownerPub) != ed25519.PublicKeySize {
		a.mu.Unlock()
		return "", errV3PairingState
	}
	caPEM := d.config.CAPEM
	spaceID := m.Header.SpaceID
	ownerID := m.Header.OwnerID
	expectedHint := lansync.SpaceHint(spaceID)
	currentOrigin := d.config.RelayURL
	port := lanDiscoveryPort
	timeout := lanDiscoveryTimeout

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	d.adminCancel = cancel
	a.mu.Unlock()

	defer func() {
		cancel()
		a.mu.Lock()
		if a.devices == d {
			d.adminCancel = nil
		}
		a.mu.Unlock()
	}()

	candidates := []string{}
	if trimmed := strings.TrimSpace(candidateOrigin); trimmed != "" {
		candidates = append(candidates, trimmed)
	} else {
		peers, _ := lansync.DiscoverPeers(ctx, port, timeout)
		// Prioritize peers whose non-secret 4-byte SpaceHint matches.
		for _, p := range peers {
			if p.SpaceHint == expectedHint {
				candidates = append(candidates, p.Origin)
			}
		}
		for _, p := range peers {
			if p.SpaceHint != expectedHint {
				candidates = append(candidates, p.Origin)
			}
		}
		if currentOrigin != "" {
			candidates = append(candidates, currentOrigin)
		}
	}

	seen := map[string]struct{}{}
	verifiedOrigin := ""
	var lastErr error
	for _, cand := range candidates {
		if _, dup := seen[cand]; dup {
			continue
		}
		seen[cand] = struct{}{}
		vOrigin, vErr := lansync.VerifyHostIdentity(ctx, cand, caPEM, spaceID, ownerID, ownerPub)
		if vErr == nil {
			verifiedOrigin = vOrigin
			break
		}
		lastErr = vErr
	}
	if verifiedOrigin == "" {
		if lastErr != nil && errors.Is(lastErr, lansync.ErrUnauthorizedLAN) {
			return "", errors.New("Обнаруженный компьютер не прошёл криптографическую проверку подписи владельца")
		}
		return "", errors.New("Основной ПК в локальной сети не найден. Проверьте, запущен ли локальный обмен на основном ПК, брандмауэр Windows и изоляцию клиентов в Wi-Fi")
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() || d.config.Confirmed == nil || d.config.Local {
		return "", ErrVaultSessionClosed
	}
	if verifiedOrigin == d.config.RelayURL {
		return verifiedOrigin, nil
	}
	view, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil || view.State == nil {
		if err != nil {
			return "", err
		}
		return "", errDeviceWorkspaceClosed
	}
	oldBinding := d.config.Confirmed.Binding
	newBinding := oldBinding
	newBinding.RelayURL = verifiedOrigin
	if err := d.store.RebindRelay(context.Background(), oldBinding, newBinding, view.Generation, view.State.Cursor); err != nil {
		return "", err
	}
	oldURL := d.config.RelayURL
	d.config.RelayURL = verifiedOrigin
	d.config.Confirmed.Binding.RelayURL = verifiedOrigin
	if err := d.save(); err != nil {
		if !errors.Is(err, errVaultCommitUncertain) {
			_ = d.store.RebindRelay(context.Background(), newBinding, oldBinding, view.Generation+1, view.State.Cursor)
			d.config.RelayURL = oldURL
			d.config.Confirmed.Binding.RelayURL = oldBinding.RelayURL
		} else {
			a.logoutLocked()
		}
		return "", err
	}
	if !view.State.Disconnected {
		if err := d.restoreSession(); err != nil {
			return "", err
		}
	}
	return verifiedOrigin, nil
}

// DiagnoseV3LAN checks local IPv4 interfaces, UDP discovery, and (when paired)
// direct TLS reachability to explain LAN/guest-Wi-Fi/firewall blocks in plain
// Russian without ever auto-switching to an external server.
func (a *App) DiagnoseV3LAN() (LANDiagnosticResult, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return LANDiagnosticResult{}, err
	}
	_, _, managedOK := configuredManagedRelay()
	fallbacks := []string{}
	if managedOK {
		fallbacks = append(fallbacks, "managed")
	}
	fallbacks = append(fallbacks, "private")

	d := a.devices
	isConfirmedRecipient := d != nil && d.config.Confirmed != nil && d.config.TransportMode == "lan" && !d.config.LANHost && !d.config.Local
	isOwnerHostRunning := d != nil && d.lanHost != nil
	relayURL, token, caPEM := "", "", ""
	if isConfirmedRecipient {
		relayURL, token, caPEM = d.config.RelayURL, d.config.Token, d.config.CAPEM
	}
	port := lanDiscoveryPort
	timeout := lanDiscoveryTimeout
	a.mu.Unlock()

	addrs, addrErr := localPrivateIPv4List()
	if addrErr != nil || (len(addrs) == 0 && !isConfirmedRecipient && !isOwnerHostRunning) {
		return LANDiagnosticResult{
			OK:            false,
			Category:      "no-local-network",
			Message:       "Локальная сеть не обнаружена: на этом компьютере нет активного локального IPv4-адреса (Wi-Fi или Ethernet).",
			Details:       "Подключите оба компьютера к одной локальной сети или явно выберите другой способ синхронизации.",
			CanRetry:      true,
			FallbackModes: fallbacks,
		}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout+5*time.Second)
	defer cancel()
	peers, _ := lansync.DiscoverPeers(ctx, port, timeout)

	if isConfirmedRecipient {
		httpClient, err := buildRelayHTTPClient(caPEM, 5*time.Second)
		if err != nil {
			return LANDiagnosticResult{
				OK:              false,
				Category:        "tls-mismatch",
				Message:         "Сохранённый сертификат доверия локального узла повреждён.",
				CanRetry:        true,
				FallbackModes:   fallbacks,
				DiscoveredCount: len(peers),
			}, nil
		}
		client, err := syncrelay.NewClient(relayURL, token, httpClient)
		if err == nil {
			_, _, pullErr := client.Pull(ctx, 0, 1)
			if pullErr == nil {
				return LANDiagnosticResult{
					OK:              true,
					Category:        "ok",
					Message:         "Связь с основным ПК по локальной сети проверена: TLS 1.3 и доступ устройства подтверждены.",
					CanRetry:        true,
					FallbackModes:   fallbacks,
					DiscoveredCount: len(peers),
				}, nil
			}
			cat, _ := classifyRelayError(pullErr)
			if cat == "tls-error" {
				return LANDiagnosticResult{
					OK:              false,
					Category:        "tls-mismatch",
					Message:         "Не удалось проверить сертификат основного ПК по прежнему адресу.",
					Details:         "Нажмите «Найти основной ПК (обновить адрес)», если роутер выдал ему новый IP-адрес.",
					CanRetry:        true,
					FallbackModes:   fallbacks,
					DiscoveredCount: len(peers),
				}, nil
			}
		}
		if len(peers) > 0 {
			return LANDiagnosticResult{
				OK:              false,
				Category:        "host-offline",
				Message:         "Прежний адрес основного ПК не отвечает, но в сети обнаружены узлы PasswordSaver.",
				Details:         "Возможно, изменился IP-адрес основного ПК (DHCP). Нажмите «Найти основной ПК (обновить адрес)» или повторите проверку.",
				CanRetry:        true,
				FallbackModes:   fallbacks,
				DiscoveredCount: len(peers),
			}, nil
		}
		return LANDiagnosticResult{
			OK:              false,
			Category:        "client-isolated",
			Message:         "Основной ПК недоступен по локальной сети: сеть может изолировать устройства (гостевой Wi-Fi / AP Isolation), брандмауэр Windows блокирует обмен или основной ПК выключен.",
			Details:         "Проверьте, что оба ПК в одной частной сети (не гостевой Wi-Fi) и на основном ПК запущен локальный обмен. Либо явно переключите способ синхронизации на внешний сервер.",
			CanRetry:        true,
			FallbackModes:   fallbacks,
			DiscoveredCount: 0,
		}, nil
	}

	if isOwnerHostRunning {
		return LANDiagnosticResult{
			OK:              true,
			Category:        "ok",
			Message:         "Локальный транспорт запущен на выбранном интерфейсе и ожидает подключения.",
			Details:         "Если второй компьютер не видит этот ПК, проверьте профиль «Частная сеть» и разрешение брандмауэра Windows либо убедитесь, что вы не в гостевом Wi-Fi с изоляцией клиентов.",
			CanRetry:        true,
			FallbackModes:   fallbacks,
			DiscoveredCount: len(peers),
		}, nil
	}

	if len(peers) > 0 {
		return LANDiagnosticResult{
			OK:              true,
			Category:        "ok",
			Message:         "В локальной сети обнаружены компьютеры PasswordSaver. Можно продолжать подключение по коду.",
			CanRetry:        true,
			FallbackModes:   fallbacks,
			DiscoveredCount: len(peers),
		}, nil
	}

	return LANDiagnosticResult{
		OK:              false,
		Category:        "client-isolated",
		Message:         "Компьютеры PasswordSaver в локальной сети не найдены: гостевой Wi-Fi может изолировать устройства (Client Isolation), брандмауэр Windows блокирует обмен или на основном ПК ещё не запущено приглашение.",
		Details:         "Убедитесь, что оба ПК в одной частной сети и на основном ПК открыт код приглашения, затем нажмите «Повторить проверку». Если сеть изолирует устройства, вы можете явно выбрать другой режим синхронизации.",
		CanRetry:        true,
		FallbackModes:   fallbacks,
		DiscoveredCount: 0,
	}, nil
}
