package cryptov2

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/hashicorp/vault/shamir"
)

const recoverySharePrefix = "PSRS1-"
const recoverySharePayloadSize = 16 + 1 + DEKSize + shamir.ShareOverhead
const RecoveryShareLength = len(recoverySharePrefix) + (recoverySharePayloadSize+4)*4/3

var ErrRecoverySharesInvalid = errors.New("invalid recovery shares: provide two different shares of one set")

// EncryptWithRecoveryShares splits the recovery secret itself, leaving the v2
// container and recovery slot unchanged. Nothing is returned on partial failure.
func (e *Engine) EncryptWithRecoveryShares(password string, plaintext []byte) ([]byte, []string, error) {
	if e == nil {
		return nil, nil, ErrInvalidParameters
	}
	key := make([]byte, DEKSize)
	defer wipe(key)
	if err := e.randomBytes(key); err != nil {
		return nil, nil, err
	}
	set := make([]byte, 16)
	defer wipe(set)
	if err := e.randomBytes(set); err != nil {
		return nil, nil, err
	}
	parts, err := shamir.Split(key, 3, 2)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		for _, part := range parts {
			wipe(part)
		}
	}()
	shares := make([]string, 3)
	released := false
	defer func() {
		if !released {
			clear(shares)
		}
	}()
	for i, part := range parts {
		payload := append(bytes.Clone(set), byte(i+1))
		payload = append(payload, part...)
		shares[i] = encodeRecoveryShare(payload)
		wipe(payload)
	}
	// Verify every printable pair before preparing a replacement container.
	for i := 0; i < 3; i++ {
		for j := i + 1; j < 3; j++ {
			recovered, err := combineRecoveryShares(shares[i], shares[j])
			valid := err == nil && bytes.Equal(recovered, key)
			wipe(recovered)
			if !valid {
				return nil, nil, ErrRecoverySharesInvalid
			}
		}
	}
	encoded, err := e.encrypt(password, plaintext, key)
	if err != nil {
		return nil, nil, err
	}
	released = true
	return encoded, shares, nil
}

func encodeRecoveryShare(payload []byte) string {
	h := sha256.New()
	h.Write([]byte("PasswordSaver/RECOVERY-SHARE/v1\x00"))
	h.Write(payload)
	digest := h.Sum(nil)
	wire := append(bytes.Clone(payload), digest[:4]...)
	defer wipe(wire)
	return recoverySharePrefix + base64.RawURLEncoding.EncodeToString(wire)
}

func decodeRecoveryShare(value string) ([]byte, error) {
	// Bound input and reject unsupported versions before decoding or interpolation.
	if len(value) != RecoveryShareLength || !strings.HasPrefix(value, recoverySharePrefix) {
		return nil, ErrRecoverySharesInvalid
	}
	wire, err := base64.RawURLEncoding.Strict().DecodeString(value[len(recoverySharePrefix):])
	if err != nil || len(wire) != recoverySharePayloadSize+4 {
		wipe(wire)
		return nil, ErrRecoverySharesInvalid
	}
	if encodeRecoveryShare(wire[:recoverySharePayloadSize]) != value || wire[16] < 1 || wire[16] > 3 || wire[recoverySharePayloadSize-1] == 0 {
		wipe(wire)
		return nil, ErrRecoverySharesInvalid
	}
	return wire, nil
}

func combineRecoveryShares(first, second string) ([]byte, error) {
	a, err := decodeRecoveryShare(first)
	if err != nil {
		return nil, err
	}
	defer wipe(a)
	b, err := decodeRecoveryShare(second)
	if err != nil {
		return nil, err
	}
	defer wipe(b)
	if !bytes.Equal(a[:16], b[:16]) || a[16] == b[16] || a[recoverySharePayloadSize-1] == b[recoverySharePayloadSize-1] {
		return nil, ErrRecoverySharesInvalid
	}
	key, err := shamir.Combine([][]byte{a[17:recoverySharePayloadSize], b[17:recoverySharePayloadSize]})
	if err != nil || len(key) != DEKSize {
		wipe(key)
		return nil, ErrRecoverySharesInvalid
	}
	return key, nil
}

// CombineRecoveryKeyShares reconstructs a legacy-compatible key. The recovery
// slot, not the share checksum, authenticates the resulting secret.
func CombineRecoveryKeyShares(first, second string) (string, error) {
	key, err := combineRecoveryShares(first, second)
	if err != nil {
		return "", err
	}
	defer wipe(key)
	return recoveryKeyPrefix + base64.RawURLEncoding.EncodeToString(key), nil
}
