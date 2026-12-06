package qrtransfer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"password-saver/internal/syncpair"
)

type Client struct {
	mu          sync.Mutex
	invite      Invitation
	keys        *syncpair.DeviceKeys
	request     []byte
	fingerprint string
	http        *http.Client
	ctx         context.Context
	cancel      context.CancelFunc
	closed      bool
}

func NewClient(qr string) (*Client, error) { return newClient(qr, time.Now()) }
func newClient(qr string, now time.Time) (*Client, error) {
	i, err := ParseInvitation(qr, now)
	if err != nil {
		return nil, err
	}
	request, fp, keys, err := syncpair.NewRequest(digest(i.Controller), now)
	if err != nil {
		return nil, err
	}
	endpoint, _ := url.Parse(i.URL)
	// The QR explicitly pins a single self-signed leaf. Normal certificate name,
	// validity and server-auth checks still run with that exact leaf as trust anchor.
	config := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 {
			return errors.New("unexpected certificate chain")
		}
		leaf := cs.PeerCertificates[0]
		sum := sha256.Sum256(leaf.Raw)
		if hex.EncodeToString(sum[:]) != i.Certificate {
			return errors.New("transfer certificate pin mismatch")
		}
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: endpoint.Hostname(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		return err
	}}
	transport := &http.Transport{TLSClientConfig: config, Proxy: nil, MaxResponseHeaderBytes: 8192}
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{invite: i, keys: keys, request: request, fingerprint: hex.EncodeToString(fp[:]), http: &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("transfer redirects forbidden") }}, ctx: ctx, cancel: cancel}, nil
}
func (c *Client) Fingerprint() string    { return c.fingerprint }
func (c *Client) Invitation() Invitation { return c.invite }
func (c *Client) Close() {
	c.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.keys = nil
	c.request = nil
	c.http.CloseIdleConnections()
}
func (c *Client) Register() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || time.Now().Unix() >= c.invite.Expires {
		return ErrInvitation
	}
	r, _ := http.NewRequestWithContext(c.ctx, http.MethodPost, c.invite.URL+"/request", bytes.NewReader(c.request))
	r.Header.Set("Content-Type", "application/cbor")
	response, err := c.http.Do(r)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		return fmt.Errorf("transfer request rejected (%d)", response.StatusCode)
	}
	return nil
}
func (c *Client) Poll() ([]Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || time.Now().Unix() >= c.invite.Expires {
		return nil, ErrInvitation
	}
	seed, exchange := c.keys.PrivateBytes()
	defer clear(seed)
	defer clear(exchange)
	signer := ed25519.NewKeyFromSeed(seed)
	defer clear(signer)
	proof := ed25519.Sign(signer, pollMessage(c.invite, c.fingerprint))
	r, _ := http.NewRequestWithContext(c.ctx, http.MethodGet, c.invite.URL+"/answer", nil)
	r.Header.Set("X-Request-Fingerprint", c.fingerprint)
	r.Header.Set("X-Request-Proof", base64.RawURLEncoding.EncodeToString(proof))
	response, err := c.http.Do(r)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusAccepted {
		return nil, ErrPending
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("transfer response rejected (%d)", response.StatusCode)
	}
	if response.ContentLength > MaxAnswer {
		return nil, errors.New("transfer body exceeds limit")
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, MaxAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(wire) > MaxAnswer {
		return nil, errors.New("transfer body exceeds limit")
	}
	m, p, err := c.keys.OpenAnswer(wire, c.request, digest(c.invite.Controller), time.Now())
	if err != nil {
		return nil, err
	}
	defer clear(p.Checkpoint)
	defer clear(p.EpochKey[:])
	return readCheckpoint(m, p)
}
