package mobileapi

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"

	"password-saver/internal/qrtransfer"
)

type Flow struct {
	mu      sync.Mutex
	client  *qrtransfer.Client
	records []qrtransfer.Record
	ready   bool
	closed  bool
}

func NewFlow(qr string) (*Flow, error) {
	c, err := qrtransfer.NewClient(qr)
	if err != nil {
		return nil, err
	}
	return &Flow{client: c}, nil
}
func (f *Flow) Fingerprint() string { return f.client.Fingerprint() }
func (f *Flow) Sender() string      { return f.client.Invitation().Controller }
func (f *Flow) Register() error     { return f.client.Register() }
func (f *Flow) Poll() (bool, error) {
	records, err := f.client.Poll()
	if errors.Is(err, qrtransfer.ErrPending) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		clear(records)
		return false, errors.New("transfer closed")
	}
	f.records = records
	f.ready = true
	return true, nil
}
func (f *Flow) Close() {
	f.client.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.records)
	f.records = nil
	f.ready = false
	f.closed = true
}
func NewCopyKey() ([]byte, error) { key := make([]byte, 32); _, err := rand.Read(key); return key, err }
func copyAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid copy key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func (f *Flow) SealCopy(key []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.ready || f.closed {
		return nil, errors.New("no verified copy")
	}
	a, err := copyAEAD(key)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(f.records)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	nonce := make([]byte, a.NonceSize())
	rand.Read(nonce)
	return a.Seal(nonce, nonce, plain, []byte("PasswordSaver/android/read-only-copy/v1")), nil
}
func OpenCopy(wire, key []byte) (string, error) {
	if len(wire) > qrtransfer.MaxAnswer || len(wire) < 28 {
		return "", errors.New("invalid copy size")
	}
	a, err := copyAEAD(key)
	if err != nil {
		return "", err
	}
	plain, err := a.Open(nil, wire[:a.NonceSize()], wire[a.NonceSize():], []byte("PasswordSaver/android/read-only-copy/v1"))
	if err != nil {
		return "", err
	}
	defer clear(plain)
	var records []qrtransfer.Record
	if err := json.Unmarshal(plain, &records); err != nil {
		return "", err
	}
	// The prototype exposes titles, IDs and logins only. Passwords never enter Java UI.
	type row struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Login string `json:"login"`
	}
	rows := make([]row, 0, len(records))
	for _, r := range records {
		rows = append(rows, row{r.ID, r.Title, r.Login})
	}
	out, err := json.Marshal(rows)
	clear(records)
	return string(out), err
}
