package lansync

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"password-saver/internal/syncpair"
	"password-saver/internal/syncrelay"
)

const (
	InvitationLifetime = 5 * time.Minute
	MaxCandidates      = 4
	MaxOpenInvitations = 4
	crockfordAlphabet  = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	lanIdentityDomain  = "PasswordSaver/lan-identity/v1"
	lanClaimDomain     = "PasswordSaver/lan-pairing-claim/v1"
	lanVerifyDomain    = "PasswordSaver/lan-verify/v1"
)

var (
	ErrInvitationNotFound = errors.New("lan invitation not found")
	ErrInvitationExpired  = errors.New("lan invitation expired")
	ErrInvitationUsed     = errors.New("lan invitation already used by another device")
	ErrPendingApproval    = errors.New("owner confirmation required")
	ErrCandidateLimit     = errors.New("too many candidate devices for this invitation")
	ErrUnauthorizedLAN    = errors.New("unauthorized lan request")
)

// VerificationCode derives a deterministic 12-digit verification code (XXXX-XXXX-XXXX)
// binding the owner controller fingerprint, recipient request fingerprint, AND the host's
// TLS CA certificate SHA-256. Any MITM substituting IP, CA, or keys produces a different code.
func VerificationCode(controllerFP, requestFP, caSHA256 string) string {
	h := sha256.New()
	h.Write([]byte(lanVerifyDomain))
	h.Write([]byte{0})
	h.Write([]byte(strings.ToLower(controllerFP)))
	h.Write([]byte{0})
	h.Write([]byte(strings.ToLower(requestFP)))
	h.Write([]byte{0})
	h.Write([]byte(strings.ToLower(caSHA256)))
	sum := h.Sum(nil)
	a := binary.BigEndian.Uint32(sum[0:4]) % 10000
	b := binary.BigEndian.Uint32(sum[4:8]) % 10000
	c := binary.BigEndian.Uint32(sum[8:12]) % 10000
	return fmt.Sprintf("%04d-%04d-%04d", a, b, c)
}

func normalizeShortCode(raw string) (string, [32]byte, bool) {
	cleaned := strings.ToUpper(strings.TrimSpace(raw))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	if len(cleaned) != 8 {
		return "", [32]byte{}, false
	}
	for i := 0; i < len(cleaned); i++ {
		if !strings.ContainsRune(crockfordAlphabet, rune(cleaned[i])) {
			return "", [32]byte{}, false
		}
	}
	formatted := cleaned[0:4] + "-" + cleaned[4:8]
	return formatted, sha256.Sum256([]byte("PasswordSaver/lan-code/v1:" + cleaned)), true
}

func generateShortCode() (string, [32]byte, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, err
	}
	defer clear(raw[:])
	var buf [8]byte
	for i := range buf {
		buf[i] = crockfordAlphabet[int(raw[i])%len(crockfordAlphabet)]
	}
	formatted, sum, _ := normalizeShortCode(string(buf[:]))
	clear(buf[:])
	return formatted, sum, nil
}

func generateRandomToken() (string, []byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	return base64.RawURLEncoding.EncodeToString(raw), raw, nil
}

// PairingCandidate is a UI-safe summary of a device requesting to pair over LAN.
type PairingCandidate struct {
	DeviceName       string `json:"deviceName"`
	DeviceID         string `json:"deviceID"`
	Fingerprint      string `json:"fingerprint"`
	VerificationCode string `json:"verificationCode"`
}

// InvitationStatus reports the live state of one LAN pairing invitation.
type InvitationStatus struct {
	ID         string             `json:"id"`
	Code       string             `json:"code"`
	Origin     string             `json:"origin"`
	DeviceName string             `json:"deviceName"`
	ExpiresAt  int64              `json:"expiresAt"`
	Expired    bool               `json:"expired"`
	Approved   string             `json:"approved,omitempty"`
	Claimed    bool               `json:"claimed"`
	Candidates []PairingCandidate `json:"candidates"`
}

type lanCandidateEntry struct {
	deviceName  string
	deviceID    string
	signingPub  ed25519.PublicKey
	requestWire []byte
}

type lanInvitation struct {
	id             string
	code           string
	codeHash       [32]byte
	invitationWire []byte
	controllerFP   [32]byte
	expiresAt      time.Time
	candidates     map[string]*lanCandidateEntry // keyed by 64-hex request fingerprint
	approvedFP     string
	answerWire     []byte
	recipientToken string
	claimed        bool
	closed         bool
}

// HostOptions configures an embedded LAN sync host.
type HostOptions struct {
	Dir           string
	HostIP        string
	ListenPort    int // 0 picks an ephemeral port
	DiscoveryPort int // 0 uses DefaultDiscoveryPort; -1 disables UDP discovery
	DeviceName    string
	SpaceID       [16]byte
	OwnerDeviceID [16]byte
	OwnerKey      ed25519.PrivateKey
	Now           func() time.Time
}

// Host runs the embedded durable syncrelay.Durable + TLS 1.3 + LAN pairing &
// identity endpoints bound strictly to one selected local IPv4 interface.
type Host struct {
	mu            sync.Mutex
	dir           string
	hostIP        string
	port          int
	origin        string
	deviceName    string
	caCert        *x509.Certificate
	caKey         *ecdsa.PrivateKey
	caPEM         string
	caSHA256      string
	durable       *syncrelay.Durable
	server        *http.Server
	discovery     *DiscoveryResponder
	spaceID       [16]byte
	ownerDeviceID [16]byte
	ownerKey      ed25519.PrivateKey
	invitations   map[[32]byte]*lanInvitation // keyed by codeHash
	byID          map[string]*lanInvitation
	closed        bool
	now           func() time.Time
}

// StartHost opens the durable SQLite relay in opts.Dir, loads or creates the
// persistent LAN CA, signs a leaf cert for opts.HostIP, and listens on opts.HostIP.
func StartHost(opts HostOptions) (*Host, error) {
	ip, err := ValidateLocalIPv4(opts.HostIP)
	if err != nil {
		return nil, err
	}
	if opts.Dir == "" {
		return nil, errors.New("lan relay directory required")
	}
	if err := os.MkdirAll(opts.Dir, 0700); err != nil {
		return nil, err
	}
	caCert, caKey, caPEM, caHash, err := loadOrCreateCA(opts.Dir)
	if err != nil {
		return nil, err
	}
	leaf, err := issueLeafForIP(caCert, caKey, ip)
	if err != nil {
		return nil, err
	}
	durable, err := syncrelay.OpenDurable(filepath.Join(opts.Dir, "relay.sqlite"))
	if err != nil {
		return nil, err
	}
	listenAddr := net.JoinHostPort(ip.String(), strconv.Itoa(opts.ListenPort))
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		durable.Close()
		return nil, err
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	devName := SanitizeDeviceName(opts.DeviceName)
	var ownerKeyCopy ed25519.PrivateKey
	if len(opts.OwnerKey) == ed25519.PrivateKeySize {
		ownerKeyCopy = append(ed25519.PrivateKey(nil), opts.OwnerKey...)
	}
	h := &Host{
		dir:           opts.Dir,
		hostIP:        ip.String(),
		port:          tcpAddr.Port,
		origin:        "https://" + net.JoinHostPort(ip.String(), strconv.Itoa(tcpAddr.Port)),
		deviceName:    devName,
		caCert:        caCert,
		caKey:         caKey,
		caPEM:         caPEM,
		caSHA256:      hex.EncodeToString(caHash[:]),
		durable:       durable,
		spaceID:       opts.SpaceID,
		ownerDeviceID: opts.OwnerDeviceID,
		ownerKey:      ownerKeyCopy,
		invitations:   map[[32]byte]*lanInvitation{},
		byID:          map[string]*lanInvitation{},
		now:           nowFn,
	}
	h.server = &http.Server{
		Handler:           http.HandlerFunc(h.serveHTTP),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{leaf},
	})
	go func() { _ = h.server.Serve(tlsLn) }()

	if opts.DiscoveryPort >= 0 {
		mode := "sync"
		disc, discErr := StartDiscoveryResponder(opts.DiscoveryPort, Announcement{
			Version:    1,
			Kind:       announceKind,
			DeviceName: devName,
			Host:       h.hostIP,
			Port:       h.port,
			Mode:       mode,
			SpaceHint:  SpaceHint(opts.SpaceID),
		})
		if discErr == nil {
			h.discovery = disc
		}
	}
	return h, nil
}

func (h *Host) Origin() string     { return h.origin }
func (h *Host) HostIP() string     { return h.hostIP }
func (h *Host) Port() int          { return h.port }
func (h *Host) CAPEM() string      { return h.caPEM }
func (h *Host) CASHA256() string   { return h.caSHA256 }
func (h *Host) DeviceName() string { return h.deviceName }

// Grant authorizes a device token directly on the embedded durable SQLite relay.
func (h *Host) Grant(ctx context.Context, deviceID string, rawToken []byte, owner bool) error {
	return h.durable.Grant(ctx, deviceID, rawToken, owner)
}

// CreateInvitation creates a new short-lived (5 min) LAN pairing invitation.
// Multiple simultaneous invitations are tracked independently up to MaxOpenInvitations.
func (h *Host) CreateInvitation(invitationWire []byte, controllerFP [32]byte) (InvitationStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return InvitationStatus{}, errors.New("lan host is closed")
	}
	now := h.now()
	h.pruneExpiredLocked(now)
	activeCount := 0
	for _, inv := range h.invitations {
		if !inv.closed && !inv.claimed && now.Before(inv.expiresAt) {
			activeCount++
		}
	}
	if activeCount >= MaxOpenInvitations {
		return InvitationStatus{}, errors.New("слишком много активных приглашений по локальной сети")
	}
	code, codeHash, err := generateShortCode()
	if err != nil {
		return InvitationStatus{}, err
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return InvitationStatus{}, err
	}
	id := hex.EncodeToString(idBytes[:])
	inv := &lanInvitation{
		id:             id,
		code:           code,
		codeHash:       codeHash,
		invitationWire: append([]byte(nil), invitationWire...),
		controllerFP:   controllerFP,
		expiresAt:      now.Add(InvitationLifetime),
		candidates:     map[string]*lanCandidateEntry{},
	}
	h.invitations[codeHash] = inv
	h.byID[id] = inv
	if h.discovery != nil {
		h.discovery.Update(Announcement{
			Version:    1,
			Kind:       announceKind,
			DeviceName: h.deviceName,
			Host:       h.hostIP,
			Port:       h.port,
			Mode:       "pairing",
			SpaceHint:  SpaceHint(h.spaceID),
		})
	}
	return h.statusLocked(inv, now), nil
}

func (h *Host) pruneExpiredLocked(now time.Time) {
	for codeHash, inv := range h.invitations {
		if inv.closed || now.After(inv.expiresAt) {
			clear(inv.answerWire)
			inv.answerWire = nil
			inv.recipientToken = ""
			delete(h.invitations, codeHash)
			delete(h.byID, inv.id)
		}
	}
}

func (h *Host) statusLocked(inv *lanInvitation, now time.Time) InvitationStatus {
	out := InvitationStatus{
		ID:         inv.id,
		Code:       inv.code,
		Origin:     h.origin,
		DeviceName: h.deviceName,
		ExpiresAt:  inv.expiresAt.Unix(),
		Expired:    inv.closed || !now.Before(inv.expiresAt),
		Approved:   inv.approvedFP,
		Claimed:    inv.claimed,
		Candidates: []PairingCandidate{},
	}
	controllerHex := hex.EncodeToString(inv.controllerFP[:])
	for fp, c := range inv.candidates {
		out.Candidates = append(out.Candidates, PairingCandidate{
			DeviceName:       c.deviceName,
			DeviceID:         c.deviceID,
			Fingerprint:      fp,
			VerificationCode: VerificationCode(controllerHex, fp, h.caSHA256),
		})
	}
	sort.Slice(out.Candidates, func(i, j int) bool { return out.Candidates[i].Fingerprint < out.Candidates[j].Fingerprint })
	return out
}

// InvitationStatus returns the current status and candidate list for invitationID.
func (h *Host) InvitationStatus(invitationID string) (InvitationStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	inv := h.byID[invitationID]
	if inv == nil {
		return InvitationStatus{}, ErrInvitationNotFound
	}
	return h.statusLocked(inv, h.now()), nil
}

// CandidateRequest returns the verified raw syncpair.Request bytes for a candidate.
func (h *Host) CandidateRequest(invitationID, requestFP string) ([]byte, string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	inv := h.byID[invitationID]
	if inv == nil {
		return nil, "", ErrInvitationNotFound
	}
	if inv.closed || !h.now().Before(inv.expiresAt) {
		return nil, "", ErrInvitationExpired
	}
	c := inv.candidates[requestFP]
	if c == nil {
		return nil, "", errors.New("выбранное устройство не найдено в списке кандидатов")
	}
	return append([]byte(nil), c.requestWire...), c.deviceID, nil
}

// ApproveCandidate binds the approved candidate to the owner's HPKE answer,
// provisions fresh per-device bearer tokens on the embedded durable SQLite relay,
// and closes any other open invitations on this host.
func (h *Host) ApproveCandidate(ctx context.Context, invitationID, requestFP string, answerWire []byte, ownerDeviceID, recipientDeviceID string) (ownerToken string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return "", errors.New("lan host is closed")
	}
	now := h.now()
	inv := h.byID[invitationID]
	if inv == nil {
		return "", ErrInvitationNotFound
	}
	if inv.closed || !now.Before(inv.expiresAt) {
		return "", ErrInvitationExpired
	}
	if inv.approvedFP != "" {
		if inv.approvedFP != requestFP {
			return "", ErrInvitationUsed
		}
		return "", ErrInvitationUsed
	}
	c := inv.candidates[requestFP]
	if c == nil || c.deviceID != recipientDeviceID {
		return "", errors.New("выбранное устройство не соответствует кандидату")
	}

	ownerTok, ownerRaw, err := generateRandomToken()
	if err != nil {
		return "", err
	}
	defer clear(ownerRaw)
	recTok, recRaw, err := generateRandomToken()
	if err != nil {
		return "", err
	}
	defer clear(recRaw)

	if err := h.durable.Grant(ctx, ownerDeviceID, ownerRaw, true); err != nil {
		return "", err
	}
	if err := h.durable.Grant(ctx, recipientDeviceID, recRaw, false); err != nil {
		return "", err
	}
	inv.approvedFP = requestFP
	inv.answerWire = append([]byte(nil), answerWire...)
	inv.recipientToken = recTok

	// Close any other simultaneous invitations so only one recipient can join.
	for otherID, other := range h.byID {
		if otherID != invitationID {
			other.closed = true
			clear(other.answerWire)
			other.answerWire = nil
			other.recipientToken = ""
		}
	}
	if h.discovery != nil {
		h.discovery.Update(Announcement{
			Version:    1,
			Kind:       announceKind,
			DeviceName: h.deviceName,
			Host:       h.hostIP,
			Port:       h.port,
			Mode:       "sync",
			SpaceHint:  SpaceHint(h.spaceID),
		})
	}
	return ownerTok, nil
}

// CancelInvitation cancels one invitation (or all if invitationID == "").
func (h *Host) CancelInvitation(invitationID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, inv := range h.byID {
		if invitationID == "" || id == invitationID {
			inv.closed = true
			clear(inv.answerWire)
			inv.answerWire = nil
			inv.recipientToken = ""
			delete(h.invitations, inv.codeHash)
			delete(h.byID, id)
		}
	}
}

// Close shuts down the HTTP server, UDP discovery responder, wipes in-memory
// secrets/answers, and closes the embedded durable SQLite relay cleanly.
func (h *Host) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	for _, inv := range h.invitations {
		inv.closed = true
		clear(inv.answerWire)
		inv.answerWire = nil
		inv.recipientToken = ""
	}
	h.invitations = nil
	h.byID = nil
	clear(h.ownerKey)
	h.ownerKey = nil
	disc := h.discovery
	h.discovery = nil
	srv := h.server
	dur := h.durable
	h.mu.Unlock()

	if disc != nil {
		disc.Close()
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if dur != nil {
		_ = dur.Close()
	}
}

func (h *Host) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		http.Error(w, "TLS required", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.URL.Path == "/v1/lan/identity" && r.Method == http.MethodGet:
		h.handleIdentity(w, r)
	case strings.HasPrefix(r.URL.Path, "/v1/lan/pairing/"):
		h.handlePairingHTTP(w, r)
	default:
		h.durable.ServeHTTP(w, r)
	}
}

func identitySignMessage(spaceID, ownerDeviceID, origin, caSHA256, nonce string) []byte {
	var out []byte
	out = append(out, lanIdentityDomain...)
	for _, s := range []string{spaceID, ownerDeviceID, origin, caSHA256, nonce} {
		out = append(out, 0)
		out = append(out, s...)
	}
	return out
}

func (h *Host) handleIdentity(w http.ResponseWriter, r *http.Request) {
	nonce := r.URL.Query().Get("nonce")
	nb, err := hex.DecodeString(nonce)
	if err != nil || len(nb) != 32 || hex.EncodeToString(nb) != nonce {
		http.Error(w, "invalid nonce", http.StatusBadRequest)
		return
	}
	h.mu.Lock()
	if h.closed || len(h.ownerKey) != ed25519.PrivateKeySize || h.spaceID == [16]byte{} || h.ownerDeviceID == [16]byte{} {
		h.mu.Unlock()
		http.Error(w, "identity unavailable", http.StatusServiceUnavailable)
		return
	}
	spaceHex := hex.EncodeToString(h.spaceID[:])
	ownerHex := hex.EncodeToString(h.ownerDeviceID[:])
	origin := h.origin
	caHash := h.caSHA256
	devName := h.deviceName
	sig := ed25519.Sign(h.ownerKey, identitySignMessage(spaceHex, ownerHex, origin, caHash, nonce))
	h.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		SpaceID       string `json:"spaceID"`
		OwnerDeviceID string `json:"ownerDeviceID"`
		Origin        string `json:"origin"`
		DeviceName    string `json:"deviceName"`
		CASHA256      string `json:"caSHA256"`
		Nonce         string `json:"nonce"`
		Signature     string `json:"signature"`
	}{spaceHex, ownerHex, origin, devName, caHash, nonce, hex.EncodeToString(sig)})
}

func claimSignMessage(invID, requestFP string, ts int64) []byte {
	return []byte(lanClaimDomain + "\x00" + invID + "\x00" + requestFP + "\x00" + strconv.FormatInt(ts, 10))
}

func (h *Host) handlePairingHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/lan/pairing/lookup":
		var body struct {
			Code string `json:"code"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128))
		dec.DisallowUnknownFields()
		if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid lookup", http.StatusBadRequest)
			return
		}
		_, codeHash, ok := normalizeShortCode(body.Code)
		if !ok {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		inv := h.invitations[codeHash]
		if inv == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if inv.closed || !h.now().Before(inv.expiresAt) {
			http.Error(w, "expired", http.StatusGone)
			return
		}
		if inv.claimed {
			http.Error(w, "used", http.StatusConflict)
			return
		}
		_ = json.NewEncoder(w).Encode(struct {
			ID         string `json:"id"`
			DeviceName string `json:"deviceName"`
			ExpiresAt  int64  `json:"expiresAt"`
			Invitation []byte `json:"invitation"`
			CAPEM      string `json:"caPEM"`
			CASHA256   string `json:"caSHA256"`
		}{inv.id, h.deviceName, inv.expiresAt.Unix(), inv.invitationWire, h.caPEM, h.caSHA256})

	case "/v1/lan/pairing/request":
		var body struct {
			Code       string `json:"code"`
			DeviceName string `json:"deviceName"`
			Request    []byte `json:"request"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		dec.DisallowUnknownFields()
		if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || len(body.Request) == 0 || len(body.Request) > 512 {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		_, codeHash, ok := normalizeShortCode(body.Code)
		if !ok {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		now := h.now()
		inv := h.invitations[codeHash]
		if inv == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if inv.closed || !now.Before(inv.expiresAt) {
			http.Error(w, "expired", http.StatusGone)
			return
		}
		parsed, fp, err := syncpair.ParseRequest(body.Request, now)
		if err != nil || parsed.Header.ControllerFingerprint != inv.controllerFP {
			http.Error(w, "invalid pairing request", http.StatusBadRequest)
			return
		}
		fpHex := hex.EncodeToString(fp[:])
		if inv.approvedFP != "" && inv.approvedFP != fpHex {
			http.Error(w, "used", http.StatusConflict)
			return
		}
		if _, exists := inv.candidates[fpHex]; !exists {
			if len(inv.candidates) >= MaxCandidates {
				http.Error(w, "candidate limit", http.StatusTooManyRequests)
				return
			}
			inv.candidates[fpHex] = &lanCandidateEntry{
				deviceName:  SanitizeDeviceName(body.DeviceName),
				deviceID:    hex.EncodeToString(parsed.Header.DeviceID[:]),
				signingPub:  append(ed25519.PublicKey(nil), parsed.Header.SigningPub[:]...),
				requestWire: append([]byte(nil), body.Request...),
			}
		}
		_ = json.NewEncoder(w).Encode(struct {
			ID               string `json:"id"`
			Fingerprint      string `json:"fingerprint"`
			VerificationCode string `json:"verificationCode"`
		}{inv.id, fpHex, VerificationCode(hex.EncodeToString(inv.controllerFP[:]), fpHex, h.caSHA256)})

	case "/v1/lan/pairing/claim":
		var body struct {
			Code        string `json:"code"`
			Fingerprint string `json:"fingerprint"`
			Timestamp   int64  `json:"timestamp"`
			Signature   string `json:"signature"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
		dec.DisallowUnknownFields()
		if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid claim", http.StatusBadRequest)
			return
		}
		_, codeHash, ok := normalizeShortCode(body.Code)
		sig, sigErr := hex.DecodeString(body.Signature)
		if !ok || sigErr != nil || len(sig) != ed25519.SignatureSize {
			http.Error(w, "invalid claim", http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		now := h.now()
		inv := h.invitations[codeHash]
		if inv == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if inv.closed || !now.Before(inv.expiresAt) {
			http.Error(w, "expired", http.StatusGone)
			return
		}
		delta := now.Sub(time.Unix(body.Timestamp, 0))
		if delta < 0 {
			delta = -delta
		}
		if delta > 2*time.Minute {
			http.Error(w, "timestamp skew", http.StatusBadRequest)
			return
		}
		cand := inv.candidates[body.Fingerprint]
		if cand == nil {
			http.Error(w, "unknown device", http.StatusForbidden)
			return
		}
		if !ed25519.Verify(cand.signingPub, claimSignMessage(inv.id, body.Fingerprint, body.Timestamp), sig) {
			http.Error(w, "bad signature", http.StatusForbidden)
			return
		}
		if inv.approvedFP == "" {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(struct {
				Status string `json:"status"`
			}{"pending"})
			return
		}
		if inv.approvedFP != body.Fingerprint {
			http.Error(w, "not approved", http.StatusForbidden)
			return
		}
		// Exact retry by the SAME approved recipient returns the exact same encrypted
		// answer and token within TTL (handles transient drop during claim response).
		// Any foreign device is strictly rejected above.
		inv.claimed = true
		_ = json.NewEncoder(w).Encode(struct {
			Answer   []byte `json:"answer"`
			Token    string `json:"token"`
			RelayURL string `json:"relayURL"`
			CAPEM    string `json:"caPEM"`
		}{inv.answerWire, inv.recipientToken, h.origin, h.caPEM})
	default:
		http.NotFound(w, r)
	}
}
