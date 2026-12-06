package syncwire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"password-saver/internal/syncmerge"
)

// ValidateEnvelopeData authenticates and decodes an envelope before checking its
// application data, even when its causal dependencies have not arrived yet.
// validate must not retain data, which is cleared when this call returns.
func ValidateEnvelopeData(wire []byte, spaceID [16]byte, epoch uint64, key []byte, signers map[[16]byte]ed25519.PublicKey, validate func(string, []byte) error) error {
	envelope, err := Parse(wire)
	if err != nil {
		return err
	}
	plaintext, err := Open(envelope, spaceID, epoch, key, signers)
	if err != nil {
		return err
	}
	defer clear(plaintext)
	op, _, err := decodeOperation(plaintext, envelope.Header.DeviceID, sha256.Sum256(wire))
	if err != nil {
		return err
	}
	defer clear(op.Data)
	if op.Action == syncmerge.Put {
		return validate(op.RecordID, op.Data)
	}
	return nil
}
