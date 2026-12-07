package syncpair

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"math"

	"password-saver/internal/syncwire"
)

const (
	reconnectCheckpointVersion            = 1
	reconnectCheckpointSignDomain         = "PasswordSaver/sync/reconnect/checkpoint/sign/v1"
	reconnectCheckpointKeyDomain          = "PasswordSaver/sync/reconnect/checkpoint/key/v1"
	reconnectCheckpointEncryptionOverhead = 12 + 16 // Random GCM nonce and tag.
	// MaxReconnectCheckpointSize bounds the complete encrypted file before decoding.
	MaxReconnectCheckpointSize = maxCheckpointSize + 256
	// MaxReconnectCursor matches the bounded relay journal for one epoch.
	MaxReconnectCursor = 4096
)

// ReconnectCheckpointHeader binds exact snapshot bytes to one current-epoch
// device and relay prefix. It carries no public key or membership supplied by a file.
type ReconnectCheckpointHeader struct {
	_              struct{} `cbor:",toarray"`
	Version        uint64
	SpaceID        [16]byte
	Epoch          uint64
	MembershipHash [32]byte
	SenderID       [16]byte
	Cursor         uint64
	CheckpointHash [32]byte
}

type signedReconnectCheckpoint struct {
	_          struct{} `cbor:",toarray"`
	Header     ReconnectCheckpointHeader
	Ciphertext []byte
	Signature  [ed25519.SignatureSize]byte
}

// SealReconnectCheckpoint authenticates and encrypts canonical current-epoch
// checkpoint bytes. The session layer must first verify their relay prefix.
// membership and fingerprint must come from authenticated local state.
func SealReconnectCheckpoint(checkpoint, membership []byte, fingerprint [32]byte, sender [16]byte, cursor uint64, epochKey []byte, signer ed25519.PrivateKey) ([]byte, error) {
	m, err := VerifySignedMembership(membership, fingerprint)
	if err != nil {
		return nil, err
	}
	h := ReconnectCheckpointHeader{Version: reconnectCheckpointVersion, SpaceID: m.Header.SpaceID,
		Epoch: m.Header.Epoch, MembershipHash: sha256.Sum256(membership), SenderID: sender,
		Cursor: cursor, CheckpointHash: sha256.Sum256(checkpoint)}
	public, err := reconnectCheckpointSigner(h, m, membership)
	if err != nil {
		return nil, err
	}
	if len(signer) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid reconnect signing key")
	}
	// Derive the public key from the seed instead of trusting the private-key suffix.
	key := ed25519.NewKeyFromSeed(signer[:ed25519.SeedSize])
	defer clear(key)
	if !bytes.Equal(public, key.Public().(ed25519.PublicKey)) {
		return nil, errors.New("reconnect signing key does not match current member")
	}
	if err := validateReconnectCheckpoint(checkpoint, m, epochKey); err != nil {
		return nil, err
	}
	aad, err := encMode.Marshal(h)
	if err != nil {
		return nil, err
	}
	gcm, err := reconnectCheckpointAEAD(epochKey)
	if err != nil {
		return nil, err
	}
	envelope := signedReconnectCheckpoint{Header: h, Ciphertext: gcm.Seal(nil, nil, checkpoint, aad)}
	input, err := envelope.signatureInput()
	if err != nil {
		return nil, err
	}
	envelope.Signature = [ed25519.SignatureSize]byte(ed25519.Sign(key, input))
	return encMode.Marshal(envelope)
}

// OpenReconnectCheckpoint verifies using only the current locally pinned
// membership and epoch key. The caller owns and must clear returned plaintext.
func OpenReconnectCheckpoint(wire, membership []byte, fingerprint [32]byte, epochKey []byte) (ReconnectCheckpointHeader, []byte, error) {
	fail := func(err error) (ReconnectCheckpointHeader, []byte, error) {
		return ReconnectCheckpointHeader{}, nil, err
	}
	if len(wire) > MaxReconnectCheckpointSize {
		return fail(errors.New("reconnect checkpoint exceeds size limit"))
	}
	var envelope signedReconnectCheckpoint
	if err := decodeCanonicalPairing(wire, &envelope); err != nil {
		return fail(err)
	}
	m, err := VerifySignedMembership(membership, fingerprint)
	if err != nil {
		return fail(err)
	}
	public, err := reconnectCheckpointSigner(envelope.Header, m, membership)
	if err != nil {
		return fail(err)
	}
	if len(envelope.Ciphertext) <= reconnectCheckpointEncryptionOverhead || len(envelope.Ciphertext) > maxCheckpointSize+reconnectCheckpointEncryptionOverhead {
		return fail(errors.New("invalid reconnect ciphertext size"))
	}
	input, err := envelope.signatureInput()
	if err != nil {
		return fail(err)
	}
	if !ed25519.Verify(public, input, envelope.Signature[:]) {
		return fail(errors.New("invalid reconnect checkpoint signature"))
	}
	gcm, err := reconnectCheckpointAEAD(epochKey)
	if err != nil {
		return fail(err)
	}
	aad, err := encMode.Marshal(envelope.Header)
	if err != nil {
		return fail(err)
	}
	checkpoint, err := gcm.Open(nil, nil, envelope.Ciphertext, aad)
	if err != nil {
		return fail(err)
	}
	if sha256.Sum256(checkpoint) != envelope.Header.CheckpointHash {
		clear(checkpoint)
		return fail(errors.New("reconnect checkpoint hash mismatch"))
	}
	if err := validateReconnectCheckpoint(checkpoint, m, epochKey); err != nil {
		clear(checkpoint)
		return fail(err)
	}
	return envelope.Header, checkpoint, nil
}

func reconnectCheckpointSigner(h ReconnectCheckpointHeader, m Membership, membership []byte) (ed25519.PublicKey, error) {
	if h.Version != reconnectCheckpointVersion || h.SpaceID != m.Header.SpaceID || h.Epoch < 2 || h.Epoch == math.MaxUint64 || h.Epoch != m.Header.Epoch ||
		h.MembershipHash != sha256.Sum256(membership) || h.Cursor > MaxReconnectCursor || h.SenderID == [16]byte{} || h.CheckpointHash == [32]byte{} {
		return nil, errors.New("invalid reconnect checkpoint binding")
	}
	for _, member := range m.Header.Members {
		if member.DeviceID == h.SenderID {
			return member.SigningPub[:], nil
		}
	}
	return nil, errors.New("reconnect sender is not a current member")
}

func validateReconnectCheckpoint(checkpoint []byte, m Membership, epochKey []byte) error {
	signers := make(map[[16]byte]ed25519.PublicKey, len(m.Header.Members))
	for _, member := range m.Header.Members {
		signers[member.DeviceID] = member.SigningPub[:]
	}
	_, err := syncwire.RestoreCheckpoint(checkpoint, m.Header.SpaceID, m.Header.Epoch+1, epochKey, signers)
	return err
}

func reconnectCheckpointAEAD(epochKey []byte) (cipher.AEAD, error) {
	if len(epochKey) != 32 {
		return nil, errors.New("invalid reconnect epoch key")
	}
	key, err := hkdf.Key(sha256.New, epochKey, nil, reconnectCheckpointKeyDomain, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (e signedReconnectCheckpoint) signatureInput() ([]byte, error) {
	encoded, err := encMode.Marshal([]any{e.Header, e.Ciphertext})
	return append([]byte(reconnectCheckpointSignDomain), encoded...), err
}
