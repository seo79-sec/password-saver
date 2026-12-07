package lansync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxLANAnswerBytes = (8 << 20) + 4096

// QRInvitation is the optional camera/pasteable payload encoding a LAN pairing target.
type QRInvitation struct {
	Version    int    `json:"v"`
	URL        string `json:"url"`
	Code       string `json:"code"`
	Controller string `json:"controller"`
	CASHA256   string `json:"ca"`
	ExpiresAt  int64  `json:"expires"`
}

func (q QRInvitation) Encode() string {
	b, _ := json.Marshal(q)
	return string(b)
}

// ParseQRInvitation validates an optional LAN QR invitation string.
func ParseQRInvitation(text string, now time.Time) (QRInvitation, error) {
	var q QRInvitation
	if len(text) > 1024 || json.Unmarshal([]byte(text), &q) != nil || q.Encode() != text || q.Version != 1 {
		return q, ErrInvitationNotFound
	}
	if _, _, ok := normalizeShortCode(q.Code); !ok {
		return q, ErrInvitationNotFound
	}
	if _, err := ValidateLANOrigin(q.URL); err != nil {
		return q, ErrInvitationNotFound
	}
	if !isHexExact(q.Controller, 32) || !isHexExact(q.CASHA256, 32) {
		return q, ErrInvitationNotFound
	}
	if q.ExpiresAt <= now.Unix() {
		return q, ErrInvitationExpired
	}
	return q, nil
}

// ValidateLANOrigin verifies an https://<private-or-loopback-ipv4>:<port> origin.
func ValidateLANOrigin(origin string) (url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return url.URL{}, errors.New("неверный локальный адрес устройства")
	}
	ip, err := ValidateLocalIPv4(u.Hostname())
	if err != nil {
		return url.URL{}, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return url.URL{}, errors.New("неверный локальный порт устройства")
	}
	u.Host = net.JoinHostPort(ip.String(), strconv.Itoa(port))
	u.Path, u.RawPath = "", ""
	return *u, nil
}

func isHexExact(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n && hex.EncodeToString(b) == s
}

// LookupResult holds the invitation and authenticated host CA returned during LAN lookup.
type LookupResult struct {
	ID         string
	Origin     string
	DeviceName string
	ExpiresAt  int64
	Invitation []byte
	CAPEM      string
	CASHA256   string
}

// LookupPairing fetches the signed invitation and host CA from a discovered LAN host.
// Because the recipient does not yet hold the host's self-signed CA, TLS verifies the
// leaf certificate chain against the CA delivered by the host AND pins its SHA-256 into
// the human VerificationCode (or matches expectedCASHA256 if scanned from QR).
func LookupPairing(ctx context.Context, origin, code, expectedCASHA256 string) (LookupResult, error) {
	u, err := ValidateLANOrigin(origin)
	if err != nil {
		return LookupResult{}, err
	}
	normalizedCode, _, ok := normalizeShortCode(code)
	if !ok {
		return LookupResult{}, ErrInvitationNotFound
	}

	var peerLeaf *x509.Certificate
	var peerCA *x509.Certificate
	// Custom VerifyConnection checks the TLS 1.3 peer cert chain against the peer-sent
	// CA and validates IP SAN + validity + ServerAuth usage (and optional QR CA pin).
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Replaced immediately by explicit VerifyConnection below.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) < 2 {
				return errors.New("lan host must present leaf and CA certificates")
			}
			leaf := cs.PeerCertificates[0]
			ca := cs.PeerCertificates[len(cs.PeerCertificates)-1]
			caSum := sha256.Sum256(ca.Raw)
			caHex := hex.EncodeToString(caSum[:])
			if expectedCASHA256 != "" && caHex != strings.ToLower(expectedCASHA256) {
				return errors.New("tls: LAN host CA does not match QR pin")
			}
			pool := x509.NewCertPool()
			pool.AddCert(ca)
			if _, err := leaf.Verify(x509.VerifyOptions{
				DNSName:   u.Hostname(),
				Roots:     pool,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}); err != nil {
				return err
			}
			peerLeaf = leaf
			peerCA = ca
			return nil
		},
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	u.Path = "/v1/lan/pairing/lookup"
	reqBytes, _ := json.Marshal(struct {
		Code string `json:"code"`
	}{normalizedCode})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(reqBytes))
	if err != nil {
		return LookupResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return LookupResult{}, err
	}
	defer resp.Body.Close()
	if err := mapLANStatus(resp.StatusCode); err != nil {
		return LookupResult{}, err
	}
	if peerLeaf == nil || peerCA == nil {
		return LookupResult{}, errors.New("tls: missing verified peer certificates")
	}
	var out struct {
		ID         string `json:"id"`
		DeviceName string `json:"deviceName"`
		ExpiresAt  int64  `json:"expiresAt"`
		Invitation []byte `json:"invitation"`
		CAPEM      string `json:"caPEM"`
		CASHA256   string `json:"caSHA256"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if err != nil {
		return LookupResult{}, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return LookupResult{}, err
	}
	// Ensure the body's CA PEM matches the exact TLS CA verified on the connection!
	actualCAHash := sha256.Sum256(peerCA.Raw)
	actualCAHex := hex.EncodeToString(actualCAHash[:])
	bodyCAHex, err := CertPEMSHA256(out.CAPEM)
	if err != nil || bodyCAHex != actualCAHex || out.CASHA256 != actualCAHex {
		return LookupResult{}, errors.New("tls: LAN CA certificate mismatch")
	}
	canonicalPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peerCA.Raw}))
	return LookupResult{
		ID:         out.ID,
		Origin:     u.Scheme + "://" + u.Host,
		DeviceName: SanitizeDeviceName(out.DeviceName),
		ExpiresAt:  out.ExpiresAt,
		Invitation: out.Invitation,
		CAPEM:      canonicalPEM,
		CASHA256:   actualCAHex,
	}, nil
}

func pinnedLANHTTPClient(caPEM string, timeout time.Duration) (*http.Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, errors.New("tls: invalid LAN CA PEM")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	return &http.Client{
		Transport:     t,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// SubmitPairingRequest sends the recipient's signed syncpair.Request to the LAN host
// over pinned TLS 1.3 and returns the invitation ID and verification code.
func SubmitPairingRequest(ctx context.Context, origin, code, caPEM, deviceName string, requestWire []byte) (invID, verifyCode string, err error) {
	u, err := ValidateLANOrigin(origin)
	if err != nil {
		return "", "", err
	}
	client, err := pinnedLANHTTPClient(caPEM, 10*time.Second)
	if err != nil {
		return "", "", err
	}
	u.Path = "/v1/lan/pairing/request"
	body, _ := json.Marshal(struct {
		Code       string `json:"code"`
		DeviceName string `json:"deviceName"`
		Request    []byte `json:"request"`
	}{code, SanitizeDeviceName(deviceName), requestWire})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if err := mapLANStatus(resp.StatusCode); err != nil {
		return "", "", err
	}
	var out struct {
		ID               string `json:"id"`
		Fingerprint      string `json:"fingerprint"`
		VerificationCode string `json:"verificationCode"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return "", "", err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", "", err
	}
	return out.ID, out.VerificationCode, nil
}

// ClaimResult carries the approved HPKE answer and auto-provisioned recipient token.
type ClaimResult struct {
	Answer   []byte
	Token    string
	RelayURL string
	CAPEM    string
}

// ClaimPairing retrieves the encrypted answer and bearer token after owner approval,
// proving possession of the recipient's Ed25519 key.
func ClaimPairing(ctx context.Context, origin, code, invID, caPEM, requestFP string, recKey ed25519.PrivateKey) (ClaimResult, error) {
	u, err := ValidateLANOrigin(origin)
	if err != nil {
		return ClaimResult{}, err
	}
	client, err := pinnedLANHTTPClient(caPEM, 15*time.Second)
	if err != nil {
		return ClaimResult{}, err
	}
	ts := time.Now().UTC().Unix()
	sig := ed25519.Sign(recKey, claimSignMessage(invID, requestFP, ts))
	u.Path = "/v1/lan/pairing/claim"
	body, _ := json.Marshal(struct {
		Code        string `json:"code"`
		Fingerprint string `json:"fingerprint"`
		Timestamp   int64  `json:"timestamp"`
		Signature   string `json:"signature"`
	}{code, requestFP, ts, hex.EncodeToString(sig)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return ClaimResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return ClaimResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusAccepted {
		return ClaimResult{}, ErrPendingApproval
	}
	if err := mapLANStatus(resp.StatusCode); err != nil {
		return ClaimResult{}, err
	}
	var out struct {
		Answer   []byte `json:"answer"`
		Token    string `json:"token"`
		RelayURL string `json:"relayURL"`
		CAPEM    string `json:"caPEM"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxLANAnswerBytes+4096))
	if err != nil {
		return ClaimResult{}, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return ClaimResult{}, err
	}
	return ClaimResult{
		Answer:   out.Answer,
		Token:    out.Token,
		RelayURL: out.RelayURL,
		CAPEM:    out.CAPEM,
	}, nil
}

// VerifyHostIdentity cryptographically challenges a discovered LAN host on a
// (possibly new) IP address over pinned TLS 1.3 and verifies its Ed25519 signature
// using the pinned OwnerSigningPub from the confirmed membership.
func VerifyHostIdentity(ctx context.Context, origin, caPEM string, spaceID, ownerDeviceID [16]byte, ownerPub ed25519.PublicKey) (string, error) {
	u, err := ValidateLANOrigin(origin)
	if err != nil {
		return "", err
	}
	caHex, err := CertPEMSHA256(caPEM)
	if err != nil {
		return "", err
	}
	client, err := pinnedLANHTTPClient(caPEM, 5*time.Second)
	if err != nil {
		return "", err
	}
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	canonOrigin := u.Scheme + "://" + u.Host
	u.Path = "/v1/lan/identity"
	u.RawQuery = "nonce=" + nonce
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("lan identity check returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		SpaceID       string `json:"spaceID"`
		OwnerDeviceID string `json:"ownerDeviceID"`
		Origin        string `json:"origin"`
		DeviceName    string `json:"deviceName"`
		CASHA256      string `json:"caSHA256"`
		Nonce         string `json:"nonce"`
		Signature     string `json:"signature"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	wantSpace := hex.EncodeToString(spaceID[:])
	wantOwner := hex.EncodeToString(ownerDeviceID[:])
	sig, err := hex.DecodeString(out.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize ||
		out.SpaceID != wantSpace || out.OwnerDeviceID != wantOwner ||
		out.Origin != canonOrigin || out.CASHA256 != caHex || out.Nonce != nonce {
		return "", ErrUnauthorizedLAN
	}
	msg := identitySignMessage(wantSpace, wantOwner, canonOrigin, caHex, nonce)
	if !ed25519.Verify(ownerPub, msg, sig) {
		return "", ErrUnauthorizedLAN
	}
	return canonOrigin, nil
}

func mapLANStatus(code int) error {
	switch code {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return ErrInvitationNotFound
	case http.StatusGone:
		return ErrInvitationExpired
	case http.StatusConflict:
		return ErrInvitationUsed
	case http.StatusTooManyRequests:
		return ErrCandidateLimit
	case http.StatusForbidden, http.StatusUnauthorized:
		return ErrUnauthorizedLAN
	default:
		return fmt.Errorf("lan host returned HTTP %d", code)
	}
}
