package qrtransfer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"password-saver/internal/syncpair"
)

type Candidate struct {
	Fingerprint string `json:"fingerprint"`
	DeviceID    string `json:"deviceID"`
}
type Status struct {
	Closed     bool        `json:"closed"`
	Candidates []Candidate `json:"candidates"`
	Approved   string      `json:"approved"`
	Expires    int64       `json:"expires"`
	Count      int         `json:"count"`
}
type Session struct {
	mu                  sync.Mutex
	invite              Invitation
	initial, checkpoint []byte
	keys                *syncpair.SpaceKeys
	requests            map[string][]byte
	answer              []byte
	approved            string
	count               int
	closed              bool
	server              *http.Server
	now                 func() time.Time
	expiry              *time.Timer
}

func NewSession(host string, records []Record) (*Session, error) {
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || ip.String() != host || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return nil, ErrInvitation
	}
	initial, fp, keys, err := syncpair.NewSpace()
	if err != nil {
		return nil, err
	}
	checkpoint, err := makeCheckpoint(initial, fp, keys, records)
	if err != nil {
		keys.Close()
		return nil, err
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		keys.Close()
		clear(checkpoint)
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		listener.Close()
		keys.Close()
		clear(checkpoint)
		return nil, err
	}
	now := time.Now()
	serial := make([]byte, 16)
	rand.Read(serial)
	template := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(serial), Subject: pkix.Name{CommonName: "PasswordSaver one-time transfer"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{ip}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		listener.Close()
		keys.Close()
		clear(checkpoint)
		return nil, err
	}
	id := make([]byte, 16)
	rand.Read(id)
	certHash := sha256.Sum256(der)
	invite := Invitation{Version: 1, ID: hex.EncodeToString(id), URL: "https://" + net.JoinHostPort(host, strings.Split(listener.Addr().String(), ":")[1]) + "/transfer/" + hex.EncodeToString(id), Expires: now.Add(Lifetime).Unix(), Controller: hex.EncodeToString(fp[:]), Certificate: hex.EncodeToString(certHash[:])}
	s := &Session{invite: invite, initial: initial, checkpoint: checkpoint, keys: keys, requests: map[string][]byte{}, count: len(records), now: time.Now}
	s.server = &http.Server{Handler: http.HandlerFunc(s.serve), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	tlsListener := tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}})
	go func() { _ = s.server.Serve(tlsListener) }()
	s.expiry = time.AfterFunc(Lifetime, s.Close)
	return s, nil
}
func (s *Session) Invitation() Invitation { return s.invite }
func (s *Session) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Status{Closed: s.closed || s.now().Unix() >= s.invite.Expires, Candidates: []Candidate{}, Approved: s.approved, Expires: s.invite.Expires, Count: s.count}
	for fp, wire := range s.requests {
		r, _, err := syncpair.ParseRequest(wire, s.now())
		if err == nil {
			out.Candidates = append(out.Candidates, Candidate{Fingerprint: fp, DeviceID: hex.EncodeToString(r.Header.DeviceID[:])})
		}
	}
	sort.Slice(out.Candidates, func(i, j int) bool { return out.Candidates[i].Fingerprint < out.Candidates[j].Fingerprint })
	return out
}
func (s *Session) Approve(fp string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.now().Unix() >= s.invite.Expires {
		return ErrInvitation
	}
	if s.approved != "" {
		if fp == s.approved {
			return nil
		}
		return ErrUsed
	}
	request := s.requests[fp]
	if request == nil || !validHex(fp, 32) {
		return errors.New("unknown phone fingerprint")
	}
	payload := syncpair.AnswerPayload{Checkpoint: s.checkpoint}
	rand.Read(payload.EpochKey[:])
	defer clear(payload.EpochKey[:])
	answer, err := s.keys.IssueAnswer(s.initial, request, digest(fp), payload, s.now())
	if err != nil {
		return err
	}
	s.answer, s.approved = answer, fp
	clear(s.checkpoint)
	s.checkpoint = nil
	if s.keys != nil {
		s.keys.Close()
		s.keys = nil
	}
	return nil
}
func (s *Session) Close() {
	s.mu.Lock()
	if s.expiry != nil {
		s.expiry.Stop()
	}
	s.closed = true
	clear(s.checkpoint)
	s.checkpoint = nil
	if s.keys != nil {
		s.keys.Close()
		s.keys = nil
	}
	s.answer = nil
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = s.server.Shutdown(ctx)
}
func (s *Session) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.RawQuery != "" || r.URL.Fragment != "" || r.URL.RawPath != "" {
		http.Error(w, "invalid path", 404)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/transfer/"+s.invite.ID+"/request" {
		wire, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
		if err != nil {
			http.Error(w, "request size", 413)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed || s.now().Unix() >= s.invite.Expires {
			http.Error(w, "expired", 410)
			return
		}
		parsed, fp, err := syncpair.ParseRequest(wire, s.now())
		if err != nil || parsed.Header.ControllerFingerprint != digest(s.invite.Controller) {
			http.Error(w, "invalid request", 400)
			return
		}
		key := hex.EncodeToString(fp[:])
		if s.approved != "" && s.approved != key {
			http.Error(w, "used", 409)
			return
		}
		if _, ok := s.requests[key]; !ok && len(s.requests) >= 4 {
			http.Error(w, "candidate limit", 429)
			return
		}
		s.requests[key] = wire
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/transfer/"+s.invite.ID+"/answer" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed || s.now().Unix() >= s.invite.Expires {
			http.Error(w, "expired", 410)
			return
		}
		fp := r.Header.Get("X-Request-Fingerprint")
		wire := s.requests[fp]
		if !validHex(fp, 32) || wire == nil {
			http.Error(w, "unknown phone", 403)
			return
		}
		parsed, _, err := syncpair.ParseRequest(wire, s.now())
		proof, decodeErr := base64.RawURLEncoding.Strict().DecodeString(r.Header.Get("X-Request-Proof"))
		if err != nil || decodeErr != nil || len(proof) != 64 || !ed25519.Verify(parsed.Header.SigningPub[:], pollMessage(s.invite, fp), proof) {
			http.Error(w, "phone proof", 403)
			return
		}
		if s.approved == "" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if s.approved != fp {
			http.Error(w, "unapproved phone", 403)
			return
		}
		w.Header().Set("Content-Type", "application/cbor")
		_, _ = w.Write(s.answer)
		return
	}
	http.Error(w, "not found", 404)
}
func pollMessage(i Invitation, fp string) []byte {
	return []byte("PasswordSaver/qr-transfer/poll/v1\x00" + i.ID + fp)
}
