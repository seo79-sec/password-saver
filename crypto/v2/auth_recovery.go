package cryptov2

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"
)

const (
	AuthRecoverySlotVersion       = 1
	AuthRecoveryMethodWebAuthnPRF = "webauthn-prf-v1"
	authRecoveryKeyDomain         = "PasswordSaver/v2/AUTH-RECOVERY-KEK/v1"
	authRecoveryProfileIDHexLen   = 32
	authRecoveryMaxCredentialSize = 1024
	authRecoveryMaxLabelRunes     = 80
)

var (
	ErrAuthRecoveryUnavailable = errors.New("v2 authenticator recovery was not configured")
	ErrAuthRecoveryInvalid     = errors.New("v2 authenticator recovery authentication failed")
	// ErrAuthRecoveryPayload indicates the authenticator wrapper opened, but
	// payload AEAD verification failed. Callers may permit explicit backup
	// recovery in this case.
	ErrAuthRecoveryPayload = errors.New("v2 authenticator recovery wrapper opened but payload authentication failed")
)

// AuthRecoverySlot is an optional versioned v2 DEK wrapper bound to a specific
// vault profile and a registered WebAuthn PRF authenticator. It coexists with
// RecoverySlot (PSRK1 / Shamir PSRS1) inside Container rev 4.
type AuthRecoverySlot struct {
	Version            uint16 `json:"version"`
	Method             string `json:"method"`
	ProfileID          string `json:"profileID"`
	AuthenticatorID    string `json:"authenticatorID,omitempty"`
	CredentialID       string `json:"credentialID"`
	Label              string `json:"label,omitempty"`
	PRFSalt            string `json:"prfSalt"`
	Salt               string `json:"salt"`
	Nonce              string `json:"nonce"`
	WrappedDEK         string `json:"wrappedDEK"`
	WindowsHelloDevice string `json:"windowsHelloDevice,omitempty"`
}

// AuthRecoveryInput carries the authenticator metadata and transient 32-byte
// PRF output required to wrap the vault DEK into an AuthRecoverySlot.
// Callers must wipe PRFOutput immediately after SetAuthRecoverySlot returns.
type AuthRecoveryInput struct {
	Method             string
	ProfileID          string
	AuthenticatorID    string
	CredentialID       []byte
	Label              string
	PRFSalt            []byte
	PRFOutput          []byte
	WindowsHelloDevice string
}

// InspectAuthRecoverySlot validates a serialized v2 container and returns a
// copy of its AuthRecoverySlot without requiring any secret.
func (e *Engine) InspectAuthRecoverySlot(serialized []byte) (*AuthRecoverySlot, error) {
	if e == nil {
		return nil, ErrInvalidParameters
	}
	v, err := e.validateContainer(serialized)
	if err != nil {
		return nil, err
	}
	if v.container.AuthRecovery == nil {
		return nil, ErrAuthRecoveryUnavailable
	}
	copySlot := *v.container.AuthRecovery
	return &copySlot, nil
}

// SetAuthRecoverySlot authenticates serialized with masterPassword, wraps the
// vault DEK into a versioned AuthRecoverySlot, and re-seals updatedPlaintext
// (or the existing plaintext when updatedPlaintext is nil) into a rev 4
// container.
//
// If an existing RecoverySlot (PSRK1 / Shamir PSRS1) is present, the existing
// DEK and RecoverySlot are preserved so offline recovery shares remain valid.
// When no RecoverySlot is present, a fresh DEK is generated so any replaced
// authenticator cannot decrypt the updated container.
func (e *Engine) SetAuthRecoverySlot(serialized []byte, masterPassword string, updatedPlaintext []byte, input AuthRecoveryInput) ([]byte, error) {
	if e == nil {
		return nil, ErrInvalidParameters
	}
	if err := validateAuthRecoveryInput(input); err != nil {
		return nil, err
	}
	opened, err := e.openContainer(masterPassword, serialized)
	if err != nil {
		return nil, err
	}
	defer wipe(opened.dek)
	defer wipe(opened.plaintext)

	plaintext := opened.plaintext
	if updatedPlaintext != nil {
		if len(updatedPlaintext) > MaxPlaintextSize {
			return nil, ErrInputTooLarge
		}
		plaintext = updatedPlaintext
	}

	algorithm := e.algorithms[opened.container.AEAD]
	if algorithm == nil {
		return nil, ErrUnsupportedAlgorithm
	}

	dek := make([]byte, DEKSize)
	defer wipe(dek)
	if opened.container.Recovery != nil {
		copy(dek, opened.dek)
	} else {
		if err := e.randomBytes(dek); err != nil {
			return nil, fmt.Errorf("secure random generation failed: %w", err)
		}
	}

	salt := make([]byte, SaltSize)
	if err := e.randomBytes(salt); err != nil {
		return nil, fmt.Errorf("secure random generation failed: %w", err)
	}
	wrapNonce, err := e.generateNonce(algorithm)
	if err != nil {
		return nil, fmt.Errorf("secure random generation failed: %w", err)
	}
	nonce, err := e.generateNonce(algorithm)
	if err != nil {
		return nil, fmt.Errorf("secure random generation failed: %w", err)
	}

	kdfConfig := upgradedKDFConfig(
		KDFConfig{Time: opened.container.KDF.Time, MemoryKiB: opened.container.KDF.MemoryKiB, Threads: opened.container.KDF.Threads},
		e.kdf,
	)
	if err := validateKDFConfig(kdfConfig); err != nil {
		return nil, err
	}
	passwordBytes := []byte(masterPassword)
	defer wipe(passwordBytes)
	kek := deriveKEK(passwordBytes, salt, kdfConfig)
	defer wipe(kek)

	updated := Container{
		Format:  FormatID,
		Version: AuthRecoveryFormatVersion,
		AEAD:    algorithm.ID(),
		KDF: KDFMetadata{
			ID:        KDFArgon2id,
			Version:   Argon2idVersion,
			Time:      kdfConfig.Time,
			MemoryKiB: kdfConfig.MemoryKiB,
			Threads:   kdfConfig.Threads,
			Salt:      base64.StdEncoding.EncodeToString(salt),
		},
		Recovery: opened.container.Recovery,
	}
	wrappedDEK, err := sealAEAD(algorithm, kek, wrapNonce, dek, makeWrapAAD(updated, salt, wrapNonce))
	if err != nil {
		return nil, err
	}
	updated.WrapNonce = base64.StdEncoding.EncodeToString(wrapNonce)
	updated.WrappedDEK = base64.StdEncoding.EncodeToString(wrappedDEK)
	updated.Nonce = base64.StdEncoding.EncodeToString(nonce)

	slot, err := e.wrapAuthRecovery(updated, algorithm, dek, input)
	if err != nil {
		return nil, err
	}
	updated.AuthRecovery = slot

	ciphertext, err := sealAEAD(algorithm, dek, nonce, plaintext, makePayloadAAD(updated, nonce))
	if err != nil {
		return nil, err
	}
	updated.Ciphertext = base64.StdEncoding.EncodeToString(ciphertext)

	result, err := json.Marshal(updated)
	if err != nil {
		return nil, err
	}
	if len(result) > MaxContainerSize {
		return nil, ErrInputTooLarge
	}
	return result, nil
}

// RemoveAuthRecoverySlot authenticates serialized with masterPassword and
// removes its AuthRecoverySlot. If a RecoverySlot (PSRK1 / Shamir PSRS1) is
// present, the container returns to rev 3 with that slot intact. Otherwise the
// DEK is rotated and a clean rev 2 container is returned.
func (e *Engine) RemoveAuthRecoverySlot(serialized []byte, masterPassword string) ([]byte, error) {
	if e == nil {
		return nil, ErrInvalidParameters
	}
	opened, err := e.openContainer(masterPassword, serialized)
	if err != nil {
		return nil, err
	}
	defer wipe(opened.dek)
	defer wipe(opened.plaintext)

	if opened.container.AuthRecovery == nil {
		return nil, ErrAuthRecoveryUnavailable
	}

	algorithm := e.algorithms[opened.container.AEAD]
	if algorithm == nil {
		return nil, ErrUnsupportedAlgorithm
	}

	dek := make([]byte, DEKSize)
	defer wipe(dek)
	targetVersion := uint16(FormatVersion)
	if opened.container.Recovery != nil {
		copy(dek, opened.dek)
		targetVersion = RecoveryFormatVersion
	} else {
		if err := e.randomBytes(dek); err != nil {
			return nil, fmt.Errorf("secure random generation failed: %w", err)
		}
	}

	salt := make([]byte, SaltSize)
	if err := e.randomBytes(salt); err != nil {
		return nil, fmt.Errorf("secure random generation failed: %w", err)
	}
	wrapNonce, err := e.generateNonce(algorithm)
	if err != nil {
		return nil, fmt.Errorf("secure random generation failed: %w", err)
	}
	nonce, err := e.generateNonce(algorithm)
	if err != nil {
		return nil, fmt.Errorf("secure random generation failed: %w", err)
	}

	kdfConfig := upgradedKDFConfig(
		KDFConfig{Time: opened.container.KDF.Time, MemoryKiB: opened.container.KDF.MemoryKiB, Threads: opened.container.KDF.Threads},
		e.kdf,
	)
	if err := validateKDFConfig(kdfConfig); err != nil {
		return nil, err
	}
	passwordBytes := []byte(masterPassword)
	defer wipe(passwordBytes)
	kek := deriveKEK(passwordBytes, salt, kdfConfig)
	defer wipe(kek)

	updated := Container{
		Format:  FormatID,
		Version: targetVersion,
		AEAD:    algorithm.ID(),
		KDF: KDFMetadata{
			ID:        KDFArgon2id,
			Version:   Argon2idVersion,
			Time:      kdfConfig.Time,
			MemoryKiB: kdfConfig.MemoryKiB,
			Threads:   kdfConfig.Threads,
			Salt:      base64.StdEncoding.EncodeToString(salt),
		},
		Recovery: opened.container.Recovery,
	}
	wrappedDEK, err := sealAEAD(algorithm, kek, wrapNonce, dek, makeWrapAAD(updated, salt, wrapNonce))
	if err != nil {
		return nil, err
	}
	updated.WrapNonce = base64.StdEncoding.EncodeToString(wrapNonce)
	updated.WrappedDEK = base64.StdEncoding.EncodeToString(wrappedDEK)
	updated.Nonce = base64.StdEncoding.EncodeToString(nonce)

	ciphertext, err := sealAEAD(algorithm, dek, nonce, opened.plaintext, makePayloadAAD(updated, nonce))
	if err != nil {
		return nil, err
	}
	updated.Ciphertext = base64.StdEncoding.EncodeToString(ciphertext)

	result, err := json.Marshal(updated)
	if err != nil {
		return nil, err
	}
	if len(result) > MaxContainerSize {
		return nil, ErrInputTooLarge
	}
	return result, nil
}

// DecryptWithAuthRecovery opens a rev 4 container using the 32-byte PRF output
// from the registered authenticator and verifies binding to expectedProfileID.
func (e *Engine) DecryptWithAuthRecovery(prfOutput []byte, expectedProfileID string, serialized []byte) ([]byte, error) {
	opened, err := e.openWithAuthRecovery(prfOutput, expectedProfileID, serialized, "")
	if err != nil {
		return nil, err
	}
	wipe(opened.dek)
	return opened.plaintext, nil
}

// UnlockWithWindowsHello uses the same opaque DEK session as password login.
func (e *Engine) UnlockWithWindowsHello(prfOutput []byte, expectedProfileID, device string, serialized []byte) (*Session, []byte, error) {
	if !validLowerHex(device, 64) {
		return nil, nil, ErrAuthRecoveryInvalid
	}
	opened, err := e.openWithAuthRecovery(prfOutput, expectedProfileID, serialized, device)
	if err != nil {
		return nil, nil, err
	}
	return e.sessionFromOpened(opened)
}

func (e *Engine) openWithAuthRecovery(prfOutput []byte, expectedProfileID string, serialized []byte, loginDevice string) (openedContainer, error) {
	if e == nil {
		return openedContainer{}, ErrInvalidParameters
	}
	if len(prfOutput) != DEKSize || !validLowerHex(expectedProfileID, authRecoveryProfileIDHexLen) {
		return openedContainer{}, ErrAuthRecoveryInvalid
	}
	v, err := e.validateContainer(serialized)
	if err != nil {
		return openedContainer{}, err
	}
	slot := v.container.AuthRecovery
	if slot == nil || (loginDevice != "" && slot.WindowsHelloDevice != loginDevice) {
		return openedContainer{}, ErrAuthRecoveryUnavailable
	}
	if subtle.ConstantTimeCompare([]byte(slot.ProfileID), []byte(expectedProfileID)) != 1 {
		return openedContainer{}, ErrAuthRecoveryInvalid
	}
	prfSalt, salt, nonce, wrapped, err := authRecoverySlotFields(slot, v.algorithm)
	if err != nil {
		return openedContainer{}, err
	}
	kek, err := hkdf.Key(sha256.New, prfOutput, salt, authRecoveryKeyDomain, DEKSize)
	if err != nil {
		return openedContainer{}, err
	}
	defer wipe(kek)

	dek, err := openAEAD(v.algorithm, kek, nonce, wrapped, authRecoveryWrapAAD(v.container, slot, prfSalt, salt, nonce))
	if err != nil || len(dek) != DEKSize {
		wipe(dek)
		return openedContainer{}, ErrAuthRecoveryInvalid
	}

	plaintext, err := v.openPayload(dek)
	if err != nil {
		wipe(dek)
		return openedContainer{}, errors.Join(ErrAuthRecoveryPayload, err)
	}
	return openedContainer{container: v.container, dek: dek, plaintext: plaintext}, nil
}

func (e *Engine) wrapAuthRecovery(container Container, algorithm AEADAlgorithm, dek []byte, input AuthRecoveryInput) (*AuthRecoverySlot, error) {
	salt := make([]byte, SaltSize)
	if err := e.randomBytes(salt); err != nil {
		return nil, err
	}
	nonce, err := e.generateNonce(algorithm)
	if err != nil {
		return nil, err
	}
	kek, err := hkdf.Key(sha256.New, input.PRFOutput, salt, authRecoveryKeyDomain, DEKSize)
	if err != nil {
		return nil, err
	}
	defer wipe(kek)

	slot := &AuthRecoverySlot{
		Version:            AuthRecoverySlotVersion,
		Method:             input.Method,
		ProfileID:          input.ProfileID,
		AuthenticatorID:    input.AuthenticatorID,
		CredentialID:       base64.RawURLEncoding.EncodeToString(input.CredentialID),
		Label:              input.Label,
		PRFSalt:            base64.StdEncoding.EncodeToString(input.PRFSalt),
		Salt:               base64.StdEncoding.EncodeToString(salt),
		Nonce:              base64.StdEncoding.EncodeToString(nonce),
		WindowsHelloDevice: input.WindowsHelloDevice,
	}
	wrapped, err := sealAEAD(algorithm, kek, nonce, dek, authRecoveryWrapAAD(container, slot, input.PRFSalt, salt, nonce))
	if err != nil {
		return nil, err
	}
	slot.WrappedDEK = base64.StdEncoding.EncodeToString(wrapped)
	return slot, nil
}

func validateAuthRecoveryInput(input AuthRecoveryInput) error {
	if input.Method != AuthRecoveryMethodWebAuthnPRF {
		return fmt.Errorf("%w: unsupported authenticator recovery method", ErrInvalidParameters)
	}
	if !validLowerHex(input.ProfileID, authRecoveryProfileIDHexLen) {
		return fmt.Errorf("%w: invalid profile ID", ErrInvalidParameters)
	}
	if input.AuthenticatorID != "" && !validLowerHex(input.AuthenticatorID, authRecoveryProfileIDHexLen) {
		return fmt.Errorf("%w: invalid authenticator ID", ErrInvalidParameters)
	}
	if len(input.CredentialID) == 0 || len(input.CredentialID) > authRecoveryMaxCredentialSize {
		return fmt.Errorf("%w: invalid credential ID length", ErrInvalidParameters)
	}
	if !validAuthRecoveryLabel(input.Label) {
		return fmt.Errorf("%w: invalid authenticator label", ErrInvalidParameters)
	}
	if input.WindowsHelloDevice != "" && !validLowerHex(input.WindowsHelloDevice, 64) {
		return ErrInvalidParameters
	}
	if len(input.PRFSalt) != SaltSize || len(input.PRFOutput) != DEKSize {
		return fmt.Errorf("%w: invalid PRF material length", ErrInvalidParameters)
	}
	return nil
}

func authRecoverySlotFields(slot *AuthRecoverySlot, algorithm AEADAlgorithm) (prfSalt, salt, nonce, wrapped []byte, err error) {
	if slot == nil {
		return nil, nil, nil, nil, nil
	}
	if slot.Version != AuthRecoverySlotVersion || slot.Method != AuthRecoveryMethodWebAuthnPRF {
		return nil, nil, nil, nil, ErrUnsupportedFormat
	}
	if !validLowerHex(slot.ProfileID, authRecoveryProfileIDHexLen) {
		return nil, nil, nil, nil, ErrInvalidContainer
	}
	if slot.AuthenticatorID != "" && !validLowerHex(slot.AuthenticatorID, authRecoveryProfileIDHexLen) {
		return nil, nil, nil, nil, ErrInvalidContainer
	}
	if !validAuthRecoveryLabel(slot.Label) || (slot.WindowsHelloDevice != "" && !validLowerHex(slot.WindowsHelloDevice, 64)) {
		return nil, nil, nil, nil, ErrInvalidContainer
	}
	credID, credErr := decodeCanonicalRawURLBase64(slot.CredentialID, authRecoveryMaxCredentialSize)
	if credErr != nil || len(credID) == 0 {
		return nil, nil, nil, nil, ErrInvalidContainer
	}
	prfSalt, prfSaltErr := decodeCanonicalBase64(slot.PRFSalt, SaltSize)
	salt, saltErr := decodeCanonicalBase64(slot.Salt, SaltSize)
	nonce, nonceErr := decodeCanonicalBase64(slot.Nonce, algorithm.NonceSize())
	wrapped, wrapErr := decodeCanonicalBase64(slot.WrappedDEK, DEKSize+algorithm.TagSize())
	if prfSaltErr != nil || len(prfSalt) != SaltSize ||
		saltErr != nil || len(salt) != SaltSize ||
		nonceErr != nil || algorithm.ValidateNonce(nonce) != nil ||
		wrapErr != nil || len(wrapped) != DEKSize+algorithm.TagSize() {
		return nil, nil, nil, nil, ErrInvalidContainer
	}
	return prfSalt, salt, nonce, wrapped, nil
}

func authRecoveryWrapAAD(container Container, slot *AuthRecoverySlot, prfSalt, salt, nonce []byte) []byte {
	var buffer bytes.Buffer
	buffer.WriteString("PasswordSaver/v2/AUTH-RECOVERY-DEK-WRAP\x00")
	writeField(&buffer, []byte(container.Format))
	_ = binary.Write(&buffer, binary.BigEndian, container.Version)
	writeField(&buffer, []byte(container.AEAD))
	_ = binary.Write(&buffer, binary.BigEndian, slot.Version)
	writeField(&buffer, []byte(slot.Method))
	writeField(&buffer, []byte(slot.ProfileID))
	writeField(&buffer, []byte(slot.AuthenticatorID))
	writeField(&buffer, []byte(slot.CredentialID))
	writeField(&buffer, []byte(slot.Label))
	writeField(&buffer, prfSalt)
	writeField(&buffer, salt)
	writeField(&buffer, nonce)
	// Existing recovery-only slots keep their original AEAD associated data.
	if slot.WindowsHelloDevice != "" {
		writeField(&buffer, []byte(slot.WindowsHelloDevice))
	}
	return buffer.Bytes()
}

func decodeCanonicalRawURLBase64(encoded string, maximumDecoded int) ([]byte, error) {
	if encoded == "" {
		return nil, ErrInvalidContainer
	}
	maximumEncoded := base64.RawURLEncoding.EncodedLen(maximumDecoded)
	if len(encoded) > maximumEncoded {
		return nil, ErrInputTooLarge
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) > maximumDecoded || base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return nil, ErrInvalidContainer
	}
	return decoded, nil
}

func validLowerHex(value string, expectedLen int) bool {
	if len(value) != expectedLen {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validAuthRecoveryLabel(label string) bool {
	if !utf8.ValidString(label) || utf8.RuneCountInString(label) > authRecoveryMaxLabelRunes {
		return false
	}
	for _, r := range label {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
