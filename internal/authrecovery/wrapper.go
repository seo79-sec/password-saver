// Package authrecovery implements the Stage 1 research prototype for
// authenticator-assisted recovery of a PasswordSaver v2 vault.
package authrecovery

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	cryptov2 "password-saver/crypto/v2"
)

const (
	WrapperFormat  = "passwordsaver-auth-recovery"
	WrapperVersion = 1

	MethodWebAuthnPRF   = "webauthn-prf-v1"
	MethodWindowsTPMCNG = "windows-tpm-cng-v1"

	SecretSize    = cryptov2.DEKSize // 32 bytes
	SaltSize      = 32
	NonceSize     = 12
	ProfileIDSize = 16

	prfKEKDomain = "PasswordSaver/v2/AUTH-RECOVERY-PRF-KEK/v1"
	prfAADDomain = "PasswordSaver/v2/AUTH-RECOVERY-WRAP/v1\x00"

	maxWrapperSize = 8192
	maxLabelRunes  = 80
)

var (
	ErrPlatformUnsupported = errors.New("authenticator recovery driver is not supported on this platform")
	ErrPRFNotSupported     = errors.New("authenticator does not support WebAuthn PRF / hmac-secret key derivation")
	ErrUserCancelled       = errors.New("authenticator verification was cancelled by the user")
	ErrDeviceUnavailable   = errors.New("registered authenticator device is unavailable")
	ErrCredentialNotFound  = errors.New("registered authenticator credential was not found or was revoked")
	ErrAuthRecoveryInvalid = errors.New("authenticator recovery wrapper verification failed")
	ErrProfileMismatch     = errors.New("authenticator recovery wrapper belongs to a different vault profile")
	ErrInvalidSecret       = errors.New("invalid recovery secret material")
)

// AuthenticatorInfo describes an authenticator reported by the OS.
type AuthenticatorInfo struct {
	Name   string `json:"name"`
	IDHex  string `json:"idHex"`
	Locked bool   `json:"locked"`
}

// WebAuthnCapabilities reports non-interactive platform WebAuthn discovery results.
type WebAuthnCapabilities struct {
	Available      bool                `json:"available"`
	APIVersion     uint32              `json:"apiVersion"`
	UVPAAvailable  bool                `json:"uvpaAvailable"`
	PRFApiReady    bool                `json:"prfApiReady"`
	Authenticators []AuthenticatorInfo `json:"authenticators"`
}

// Wrapper is the versioned, profile-bound recovery wrapper stored alongside a
// vault profile. It NEVER contains the master password, TOTP secrets, or raw
// PRF outputs.
type Wrapper struct {
	Format          string `json:"format"`
	Version         uint16 `json:"version"`
	ProfileID       string `json:"profileID"`
	Method          string `json:"method"`
	AuthenticatorID string `json:"authenticatorID"`
	CredentialID    string `json:"credentialID"`
	Label           string `json:"label"`
	PRFSalt         string `json:"prfSalt,omitempty"`
	WrapSalt        string `json:"wrapSalt,omitempty"`
	WrapNonce       string `json:"wrapNonce,omitempty"`
	WrappedSecret   string `json:"wrappedSecret"`
	CreatedAt       int64  `json:"createdAt"`
}

// SealWithPRF wraps an independent 32-byte recoverySecret under a KEK derived
// via HKDF-SHA256 from a 32-byte WebAuthn PRF output, binding the AEAD tag to
// profileID, authenticatorID, credentialID, and salts.
func SealWithPRF(profileID [ProfileIDSize]byte, authenticatorID string, credentialID, prfSalt, prfOutput, recoverySecret []byte, label string) (*Wrapper, error) {
	if len(credentialID) == 0 || len(prfSalt) != SaltSize || len(prfOutput) != SecretSize || len(recoverySecret) != SecretSize {
		return nil, ErrInvalidSecret
	}
	if profileID == [ProfileIDSize]byte{} {
		return nil, ErrProfileMismatch
	}
	wrapSalt := make([]byte, SaltSize)
	if _, err := rand.Read(wrapSalt); err != nil {
		return nil, err
	}
	wrapNonce := make([]byte, NonceSize)
	if _, err := rand.Read(wrapNonce); err != nil {
		return nil, err
	}
	kek, err := hkdf.Key(sha256.New, prfOutput, wrapSalt, prfKEKDomain, SecretSize)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	w := &Wrapper{
		Format:          WrapperFormat,
		Version:         WrapperVersion,
		ProfileID:       hex.EncodeToString(profileID[:]),
		Method:          MethodWebAuthnPRF,
		AuthenticatorID: strings.TrimSpace(authenticatorID),
		CredentialID:    base64.RawURLEncoding.EncodeToString(credentialID),
		Label:           sanitizeLabel(label),
		PRFSalt:         base64.StdEncoding.EncodeToString(prfSalt),
		WrapSalt:        base64.StdEncoding.EncodeToString(wrapSalt),
		WrapNonce:       base64.StdEncoding.EncodeToString(wrapNonce),
		CreatedAt:       time.Now().Unix(),
	}
	aad := wrapperAAD(w)
	sealed := aead.Seal(nil, wrapNonce, recoverySecret, aad)
	w.WrappedSecret = base64.StdEncoding.EncodeToString(sealed)
	return w, nil
}

// OpenWithPRF verifies the profile binding and AEAD tag of w using the 32-byte
// WebAuthn PRF output and returns the unwrapped 32-byte recovery secret.
// Callers MUST clear the returned slice after use.
func OpenWithPRF(w *Wrapper, expectedProfileID [ProfileIDSize]byte, prfOutput []byte) ([]byte, error) {
	if w == nil || len(prfOutput) != SecretSize {
		return nil, ErrAuthRecoveryInvalid
	}
	if err := ValidateWrapper(w, expectedProfileID); err != nil {
		return nil, err
	}
	if w.Method != MethodWebAuthnPRF {
		return nil, ErrAuthRecoveryInvalid
	}
	wrapSalt, err := base64.StdEncoding.Strict().DecodeString(w.WrapSalt)
	if err != nil || len(wrapSalt) != SaltSize {
		return nil, ErrAuthRecoveryInvalid
	}
	wrapNonce, err := base64.StdEncoding.Strict().DecodeString(w.WrapNonce)
	if err != nil || len(wrapNonce) != NonceSize {
		return nil, ErrAuthRecoveryInvalid
	}
	sealed, err := base64.StdEncoding.Strict().DecodeString(w.WrappedSecret)
	if err != nil || len(sealed) != SecretSize+16 {
		return nil, ErrAuthRecoveryInvalid
	}
	kek, err := hkdf.Key(sha256.New, prfOutput, wrapSalt, prfKEKDomain, SecretSize)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, wrapNonce, sealed, wrapperAAD(w))
	if err != nil || len(plain) != SecretSize {
		clear(plain)
		return nil, ErrAuthRecoveryInvalid
	}
	return plain, nil
}

// ValidateWrapper checks structure, version, and profile binding without opening.
func ValidateWrapper(w *Wrapper, expectedProfileID [ProfileIDSize]byte) error {
	if w == nil || w.Format != WrapperFormat || w.Version != WrapperVersion {
		return ErrAuthRecoveryInvalid
	}
	wantProfile := hex.EncodeToString(expectedProfileID[:])
	if expectedProfileID == [ProfileIDSize]byte{} || w.ProfileID != wantProfile {
		return ErrProfileMismatch
	}
	if w.Method != MethodWebAuthnPRF && w.Method != MethodWindowsTPMCNG {
		return ErrAuthRecoveryInvalid
	}
	if strings.TrimSpace(w.CredentialID) == "" || strings.TrimSpace(w.WrappedSecret) == "" {
		return ErrAuthRecoveryInvalid
	}
	if w.Method == MethodWebAuthnPRF {
		prfSalt, err := base64.StdEncoding.Strict().DecodeString(w.PRFSalt)
		if err != nil || len(prfSalt) != SaltSize {
			return ErrAuthRecoveryInvalid
		}
	}
	return nil
}

// MarshalWrapper encodes w as bounded canonical JSON.
func MarshalWrapper(w *Wrapper) ([]byte, error) {
	if w == nil {
		return nil, ErrAuthRecoveryInvalid
	}
	data, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}
	if len(data) > maxWrapperSize {
		return nil, ErrAuthRecoveryInvalid
	}
	return data, nil
}

// ParseWrapper decodes strict JSON with unknown fields rejected.
func ParseWrapper(data []byte) (*Wrapper, error) {
	if len(data) == 0 || len(data) > maxWrapperSize {
		return nil, ErrAuthRecoveryInvalid
	}
	var w Wrapper
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return nil, ErrAuthRecoveryInvalid
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil, ErrAuthRecoveryInvalid
	}
	if w.Format != WrapperFormat || w.Version != WrapperVersion {
		return nil, ErrAuthRecoveryInvalid
	}
	return &w, nil
}

// EncodeRecoveryKeyFromSecret formats a 32-byte recovery secret as a canonical
// PSRK1-... printable key compatible with crypto/v2 recovery slots.
func EncodeRecoveryKeyFromSecret(secret []byte) (string, error) {
	if len(secret) != SecretSize {
		return "", ErrInvalidSecret
	}
	return "PSRK1-" + base64.RawURLEncoding.EncodeToString(secret), nil
}

// DecodeRecoverySecret extracts the raw 32-byte secret from a PSRK1-... key.
func DecodeRecoverySecret(printableKey string) ([]byte, error) {
	body, ok := strings.CutPrefix(printableKey, "PSRK1-")
	if !ok || len(body) != base64.RawURLEncoding.EncodedLen(SecretSize) {
		return nil, ErrInvalidSecret
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil || len(raw) != SecretSize {
		clear(raw)
		return nil, ErrInvalidSecret
	}
	return raw, nil
}

// RejectShortCodeAsKeyMaterial explicitly enforces the invariant that a 6-digit
// TOTP code (or any short OTP) can NEVER be treated as decryption key material.
func RejectShortCodeAsKeyMaterial(candidate []byte) error {
	if len(candidate) != SecretSize {
		return ErrInvalidSecret
	}
	return nil
}

func wrapperAAD(w *Wrapper) []byte {
	var buf bytes.Buffer
	buf.WriteString(prfAADDomain)
	writeAADField(&buf, []byte(w.Format))
	_ = binary.Write(&buf, binary.BigEndian, w.Version)
	writeAADField(&buf, []byte(w.ProfileID))
	writeAADField(&buf, []byte(w.Method))
	writeAADField(&buf, []byte(w.AuthenticatorID))
	writeAADField(&buf, []byte(w.CredentialID))
	writeAADField(&buf, []byte(w.PRFSalt))
	writeAADField(&buf, []byte(w.WrapSalt))
	writeAADField(&buf, []byte(w.WrapNonce))
	return buf.Bytes()
}

func writeAADField(buf *bytes.Buffer, b []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(b)))
	buf.Write(b)
}

func sanitizeLabel(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || !utf8.ValidString(s) {
		return "Аутентификатор"
	}
	runes := []rune(s)
	if len(runes) > maxLabelRunes {
		runes = runes[:maxLabelRunes]
	}
	return string(runes)
}
