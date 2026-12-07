// Package qrtransfer implements a bounded, one-recipient snapshot transfer demo.
// Trust starts with the QR on the unlocked Windows device, not network discovery.
package qrtransfer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"time"
	"unicode/utf8"

	"password-saver/internal/syncmerge"
	"password-saver/internal/syncpair"
	"password-saver/internal/syncwire"
)

const MaxAnswer = (8 << 20) + (4 << 10)
const Lifetime = 5 * time.Minute
const MaxClockSkew = time.Minute

var ErrInvitation = errors.New("invalid or expired transfer invitation")
var ErrUsed = errors.New("transfer invitation belongs to another recipient")
var ErrPending = errors.New("owner confirmation is required")

type Invitation struct {
	Version     int    `json:"v"`
	ID          string `json:"id"`
	URL         string `json:"url"`
	Expires     int64  `json:"expires"`
	Controller  string `json:"controller"`
	Certificate string `json:"certificate"`
}

func (i Invitation) Encode() string { wire, _ := json.Marshal(i); return string(wire) }
func ParseInvitation(text string, now time.Time) (Invitation, error) {
	var i Invitation
	if len(text) > 2048 || json.Unmarshal([]byte(text), &i) != nil || i.Encode() != text || i.Version != 1 || !validHex(i.ID, 16) || !validHex(i.Controller, 32) || !validHex(i.Certificate, 32) || i.Expires <= now.Unix() || i.Expires > now.Add(Lifetime+MaxClockSkew).Unix() {
		return i, ErrInvitation
	}
	u, err := url.Parse(i.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.Path != "/transfer/"+i.ID {
		return i, ErrInvitation
	}
	ip := net.ParseIP(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if ip == nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || err != nil || port < 1 || port > 65535 || u.Host != net.JoinHostPort(ip.String(), u.Port()) {
		return i, ErrInvitation
	}
	return i, nil
}
func validHex(s string, n int) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == n && hex.EncodeToString(b) == s
}
func digest(s string) (out [32]byte) { b, _ := hex.DecodeString(s); copy(out[:], b); return }

type Record struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Login     string `json:"login"`
	Password  string `json:"password"`
	UpdatedAt int64  `json:"updatedAt"`
}

func validateRecords(records []Record) error {
	if len(records) > 4096 {
		return errors.New("snapshot record limit exceeded")
	}
	seen := map[string]bool{}
	for _, r := range records {
		if r.ID == "" || len(r.ID) > 256 || !utf8.ValidString(r.ID) || seen[r.ID] || len(r.Title)+len(r.Login)+len(r.Password) > 32000 {
			return errors.New("invalid snapshot records")
		}
		seen[r.ID] = true
	}
	return nil
}
func makeCheckpoint(initial []byte, fp [32]byte, keys *syncpair.SpaceKeys, records []Record) ([]byte, error) {
	if err := validateRecords(records); err != nil {
		return nil, err
	}
	m, err := syncpair.VerifyMembership(initial, nil, fp)
	if err != nil {
		return nil, err
	}
	h := m.Header
	epoch := make([]byte, 32)
	rand.Read(epoch)
	defer clear(epoch)
	signer := keys.DeviceSigningKey()
	defer clear(signer)
	receiver := syncwire.NewReceiver(h.SpaceID, h.Epoch, epoch, map[[16]byte]ed25519.PublicKey{h.OwnerID: h.Members[0].SigningPub[:]})
	var prev [32]byte
	seen := map[[16]byte]bool{}
	for index, r := range records {
		hash := sha256.Sum256(append([]byte("PasswordSaver/qr-record/v1\x00"), []byte(r.ID)...))
		var id [16]byte
		copy(id[:], hash[:16])
		if seen[id] {
			return nil, errors.New("record identity collision")
		}
		seen[id] = true
		data, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		wire, sum, err := syncwire.SealOperation(syncwire.Header{Type: 1, Version: 1, SpaceID: h.SpaceID, Epoch: h.Epoch, DeviceID: h.OwnerID, Seq: uint64(index + 1), PrevHash: prev}, syncwire.LocalOperation{RecordID: id, Action: syncmerge.Put, Data: data}, epoch, signer)
		clear(data)
		if err != nil {
			return nil, err
		}
		prev = sum
		if got := receiver.Receive(wire); got.Status != syncmerge.Applied {
			return nil, errors.New("snapshot seed rejected")
		}
	}
	return receiver.MarshalCheckpoint()
}
func readCheckpoint(m syncpair.Membership, p syncpair.AnswerPayload) ([]Record, error) {
	h := m.Header
	signers := map[[16]byte]ed25519.PublicKey{}
	for _, member := range h.Members {
		signers[member.DeviceID] = member.SigningPub[:]
	}
	receiver, err := syncwire.RestoreCheckpoint(p.Checkpoint, h.SpaceID, h.Epoch, p.EpochKey[:], signers)
	if err != nil {
		return nil, err
	}
	records := make([]Record, 0)
	for _, r := range receiver.Snapshot() {
		if len(r.Versions) != 1 || r.Versions[0].Action != syncmerge.Put {
			return nil, errors.New("snapshot contains unsupported conflicts")
		}
		var record Record
		decoder := json.NewDecoder(bytes.NewReader(r.Versions[0].Data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&record); err != nil {
			return nil, err
		}
		canonical, err := json.Marshal(record)
		if err != nil || !bytes.Equal(canonical, r.Versions[0].Data) {
			clear(canonical)
			return nil, errors.New("noncanonical snapshot record")
		}
		clear(canonical)
		expected := sha256.Sum256(append([]byte("PasswordSaver/qr-record/v1\x00"), []byte(record.ID)...))
		if r.ID != hex.EncodeToString(expected[:16]) {
			return nil, errors.New("snapshot record identity mismatch")
		}
		records = append(records, record)
	}
	return records, validateRecords(records)
}
