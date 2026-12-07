package syncrelay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

var (
	ErrPairingNotFound     = errors.New("pairing code not found")
	ErrPairingExpired      = errors.New("pairing code expired")
	ErrPairingUsed         = errors.New("pairing code already used")
	ErrPairingNotApproved  = errors.New("pairing not approved yet")
	ErrPairingRateLimited  = errors.New("too many pairing attempts")
	ErrSpaceOwnership      = errors.New("space belongs to another owner")
)

// ManagedClient speaks the managed HTTPS pairing and provisioning API.
// Sync envelopes and revocation continue to use syncrelay.Client unchanged.
type ManagedClient struct {
	endpoint  url.URL
	transport *http.Client
}

// ManagedPairingSlot is returned when the owner creates a one-time pairing code.
type ManagedPairingSlot struct {
	Code      string `json:"code"`
	ExpiresAt int64  `json:"expiresAt"`
}

// ManagedPairingLookup is returned when a recipient looks up a pairing code.
type ManagedPairingLookup struct {
	Invitation []byte `json:"invitation"`
	ExpiresAt  int64  `json:"expiresAt"`
}

// ManagedPairingStatus reports the owner's view of an active pairing slot.
type ManagedPairingStatus struct {
	State           string `json:"state"`
	ExpiresAt       int64  `json:"expiresAt"`
	RecipientDevice string `json:"recipientDevice,omitempty"`
	Request         []byte `json:"request,omitempty"`
}

// ManagedPairingClaim holds the signed HPKE answer and single-use recipient bearer token.
type ManagedPairingClaim struct {
	Answer []byte `json:"answer"`
	Token  string `json:"token"`
}

// ManagedSpaceProvision holds newly issued bearer tokens for a space switch.
type ManagedSpaceProvision struct {
	OwnerToken string `json:"ownerToken"`
	PeerToken  string `json:"peerToken,omitempty"`
}

// NewManagedClient validates an HTTPS origin and clones a TLS 1.3 HTTP transport.
func NewManagedClient(origin string, httpClient *http.Client) (*ManagedClient, error) {
	endpoint, err := url.Parse(origin)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
		(endpoint.Path != "" && endpoint.Path != "/") || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return nil, errors.New("relay URL must be an HTTPS origin")
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	rt := httpClient.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	transport, ok := rt.(*http.Transport)
	if !ok || transport == nil || transport.DialTLS != nil || transport.DialTLSContext != nil ||
		(transport.TLSClientConfig != nil && transport.TLSClientConfig.InsecureSkipVerify) {
		return nil, errors.New("relay requires a transport with standard TLS verification")
	}
	transport = transport.Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	} else {
		transport.TLSClientConfig.ServerName = ""
		if transport.TLSClientConfig.MinVersion < tls.VersionTLS13 {
			transport.TLSClientConfig.MinVersion = tls.VersionTLS13
		}
	}
	endpoint.Path, endpoint.RawPath = "", ""
	return &ManagedClient{
		endpoint: *endpoint,
		transport: &http.Client{
			Transport:     transport,
			Timeout:       httpClient.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Origin returns the canonical HTTPS origin of this managed relay.
func (c *ManagedClient) Origin() string { return c.endpoint.Scheme + "://" + c.endpoint.Host }

func (c *ManagedClient) postJSON(ctx context.Context, path string, reqBody any, maxResp int64, respBody any) error {
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	defer clear(raw)
	target := c.endpoint
	target.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.transport.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		switch resp.StatusCode {
		case http.StatusNotFound:
			return ErrPairingNotFound
		case http.StatusGone:
			return ErrPairingExpired
		case http.StatusConflict:
			msgBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
			if bytes.Contains(bytes.ToLower(msgBytes), []byte("not approved")) {
				return ErrPairingNotApproved
			}
			return ErrPairingUsed
		case http.StatusTooManyRequests:
			return ErrPairingRateLimited
		case http.StatusForbidden:
			return ErrSpaceOwnership
		case http.StatusUnauthorized:
			return ErrUnauthorized
		case http.StatusInsufficientStorage:
			return ErrQuotaExceeded
		default:
			return fmt.Errorf("managed relay returned HTTP status %d", resp.StatusCode)
		}
	}
	if respBody == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > maxResp {
		return ErrRelayResponseTooLarge
	}
	if err := json.Unmarshal(data, respBody); err != nil {
		return ErrInvalidRelayResponse
	}
	return nil
}

// CreatePairing publishes a signed invitation and returns a short-lived lookup code.
func (c *ManagedClient) CreatePairing(ctx context.Context, spaceID, ownerDevice string, ownerKey ed25519.PrivateKey, invitation []byte, now time.Time) (ManagedPairingSlot, error) {
	ts := now.UTC().Unix()
	pub := ownerKey.Public().(ed25519.PublicKey)
	invHash := sha256.Sum256(invitation)
	msg := managedSignMessage(managedCreateDomain, []byte(spaceID), []byte(ownerDevice), invHash[:], []byte(strconv.FormatInt(ts, 10)))
	sig := ed25519.Sign(ownerKey, msg)
	var out ManagedPairingSlot
	err := c.postJSON(ctx, "/v1/managed/pairings", struct {
		SpaceID     string `json:"spaceID"`
		OwnerDevice string `json:"ownerDevice"`
		OwnerPub    string `json:"ownerPub"`
		Invitation  []byte `json:"invitation"`
		Timestamp   int64  `json:"timestamp"`
		Signature   string `json:"signature"`
	}{spaceID, ownerDevice, hex.EncodeToString(pub), invitation, ts, hex.EncodeToString(sig)}, 1024, &out)
	return out, err
}

// LookupPairing fetches the public signed invitation for a one-time pairing code.
func (c *ManagedClient) LookupPairing(ctx context.Context, code string) (ManagedPairingLookup, error) {
	var out ManagedPairingLookup
	err := c.postJSON(ctx, "/v1/managed/pairings/lookup", struct {
		Code string `json:"code"`
	}{code}, maxInvitationBytes+2048, &out)
	return out, err
}

// SubmitPairingRequest uploads a recipient's signed syncpair request to the one-time slot.
func (c *ManagedClient) SubmitPairingRequest(ctx context.Context, code, recipientDevice string, recipientKey ed25519.PrivateKey, request []byte, now time.Time) error {
	_, codeHash, ok := normalizePairingCode(code)
	if !ok {
		return ErrPairingNotFound
	}
	ts := now.UTC().Unix()
	pub := recipientKey.Public().(ed25519.PublicKey)
	reqHash := sha256.Sum256(request)
	msg := managedSignMessage(managedRequestDomain, codeHash[:], []byte(recipientDevice), reqHash[:], []byte(strconv.FormatInt(ts, 10)))
	sig := ed25519.Sign(recipientKey, msg)
	return c.postJSON(ctx, "/v1/managed/pairings/request", struct {
		Code            string `json:"code"`
		RecipientDevice string `json:"recipientDevice"`
		RecipientPub    string `json:"recipientPub"`
		Request         []byte `json:"request"`
		Timestamp       int64  `json:"timestamp"`
		Signature       string `json:"signature"`
	}{code, recipientDevice, hex.EncodeToString(pub), request, ts, hex.EncodeToString(sig)}, 256, nil)
}

// PairingStatus polls the pairing slot on behalf of the owner.
func (c *ManagedClient) PairingStatus(ctx context.Context, code, ownerDevice string, ownerKey ed25519.PrivateKey, now time.Time) (ManagedPairingStatus, error) {
	_, codeHash, ok := normalizePairingCode(code)
	if !ok {
		return ManagedPairingStatus{}, ErrPairingNotFound
	}
	ts := now.UTC().Unix()
	msg := managedSignMessage(managedStatusDomain, codeHash[:], []byte(ownerDevice), []byte(strconv.FormatInt(ts, 10)))
	sig := ed25519.Sign(ownerKey, msg)
	var out ManagedPairingStatus
	err := c.postJSON(ctx, "/v1/managed/pairings/status", struct {
		Code        string `json:"code"`
		OwnerDevice string `json:"ownerDevice"`
		Timestamp   int64  `json:"timestamp"`
		Signature   string `json:"signature"`
	}{code, ownerDevice, ts, hex.EncodeToString(sig)}, maxPairingRequestBytes+2048, &out)
	return out, err
}

// ApprovePairing submits the owner's encrypted answer and provisions per-device tokens.
func (c *ManagedClient) ApprovePairing(ctx context.Context, code, spaceID, ownerDevice, recipientDevice string, ownerKey ed25519.PrivateKey, answer []byte, now time.Time) (string, error) {
	_, codeHash, ok := normalizePairingCode(code)
	if !ok {
		return "", ErrPairingNotFound
	}
	ts := now.UTC().Unix()
	ansHash := sha256.Sum256(answer)
	msg := managedSignMessage(managedApproveDomain, codeHash[:], []byte(spaceID), []byte(ownerDevice), []byte(recipientDevice), ansHash[:], []byte(strconv.FormatInt(ts, 10)))
	sig := ed25519.Sign(ownerKey, msg)
	var out struct {
		OwnerToken string `json:"ownerToken"`
	}
	err := c.postJSON(ctx, "/v1/managed/pairings/approve", struct {
		Code            string `json:"code"`
		SpaceID         string `json:"spaceID"`
		OwnerDevice     string `json:"ownerDevice"`
		RecipientDevice string `json:"recipientDevice"`
		Answer          []byte `json:"answer"`
		Timestamp       int64  `json:"timestamp"`
		Signature       string `json:"signature"`
	}{code, spaceID, ownerDevice, recipientDevice, answer, ts, hex.EncodeToString(sig)}, 512, &out)
	return out.OwnerToken, err
}

// ClaimPairing claims the single-use encrypted answer and bearer token for the recipient.
func (c *ManagedClient) ClaimPairing(ctx context.Context, code, recipientDevice string, recipientKey ed25519.PrivateKey, now time.Time) (ManagedPairingClaim, error) {
	_, codeHash, ok := normalizePairingCode(code)
	if !ok {
		return ManagedPairingClaim{}, ErrPairingNotFound
	}
	ts := now.UTC().Unix()
	msg := managedSignMessage(managedClaimDomain, codeHash[:], []byte(recipientDevice), []byte(strconv.FormatInt(ts, 10)))
	sig := ed25519.Sign(recipientKey, msg)
	var out ManagedPairingClaim
	err := c.postJSON(ctx, "/v1/managed/pairings/claim", struct {
		Code            string `json:"code"`
		RecipientDevice string `json:"recipientDevice"`
		Timestamp       int64  `json:"timestamp"`
		Signature       string `json:"signature"`
	}{code, recipientDevice, ts, hex.EncodeToString(sig)}, maxPairingAnswerBytes+4096, &out)
	return out, err
}

// CancelPairing cancels an open pairing slot on behalf of the owner.
func (c *ManagedClient) CancelPairing(ctx context.Context, code, ownerDevice string, ownerKey ed25519.PrivateKey, now time.Time) error {
	_, codeHash, ok := normalizePairingCode(code)
	if !ok {
		return nil
	}
	ts := now.UTC().Unix()
	msg := managedSignMessage(managedCancelDomain, codeHash[:], []byte(ownerDevice), []byte(strconv.FormatInt(ts, 10)))
	sig := ed25519.Sign(ownerKey, msg)
	return c.postJSON(ctx, "/v1/managed/pairings/cancel", struct {
		Code        string `json:"code"`
		OwnerDevice string `json:"ownerDevice"`
		Timestamp   int64  `json:"timestamp"`
		Signature   string `json:"signature"`
	}{code, ownerDevice, ts, hex.EncodeToString(sig)}, 256, nil)
}

// ProvisionSpace registers/authenticates an existing owner space on the managed relay
// (for example, when transitioning from a private relay to the managed relay).
func (c *ManagedClient) ProvisionSpace(ctx context.Context, spaceID, ownerDevice, peerDevice string, ownerKey ed25519.PrivateKey, now time.Time) (ManagedSpaceProvision, error) {
	ts := now.UTC().Unix()
	pub := ownerKey.Public().(ed25519.PublicKey)
	msg := managedSignMessage(managedProvisionDomain, []byte(spaceID), []byte(ownerDevice), []byte(peerDevice), []byte(strconv.FormatInt(ts, 10)))
	sig := ed25519.Sign(ownerKey, msg)
	var out ManagedSpaceProvision
	err := c.postJSON(ctx, "/v1/managed/spaces/provision", struct {
		SpaceID     string `json:"spaceID"`
		OwnerDevice string `json:"ownerDevice"`
		OwnerPub    string `json:"ownerPub"`
		PeerDevice  string `json:"peerDevice,omitempty"`
		Timestamp   int64  `json:"timestamp"`
		Signature   string `json:"signature"`
	}{spaceID, ownerDevice, hex.EncodeToString(pub), peerDevice, ts, hex.EncodeToString(sig)}, 1024, &out)
	return out, err
}
