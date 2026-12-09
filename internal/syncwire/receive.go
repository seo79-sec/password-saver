package syncwire

import (
	"bytes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"password-saver/internal/syncmerge"
)

const maxParents = 32

// ErrChangeFork identifies different envelopes signed for one writer's sequence number.
var ErrChangeFork = errors.New("change writer sequence has conflicting envelopes")

type changePayload struct {
	_        struct{} `cbor:",toarray"`
	RecordID [16]byte
	Parents  [][32]byte
	Action   uint64
	Data     []byte
}

var payloadDecMode = func() cbor.DecMode {
	options := decMode.DecOptions()
	options.MaxArrayElements = maxParents
	mode, err := options.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

type writerChain struct {
	seq  uint64
	hash [32]byte
	seen map[uint64][32]byte // hashes of accepted envelopes and envelopes waiting for dependencies
}

type verifiedEnvelope struct {
	header  Header
	digest  [32]byte
	op      syncmerge.Operation
	parents [][32]byte
}

// Receiver owns an in-memory replica and writer chains for one space and epoch.
// Callers must serialize access to a Receiver.
type Receiver struct {
	spaceID  [16]byte
	epoch    uint64
	epochKey []byte
	signers  map[[16]byte]ed25519.PublicKey
	aeads    map[[16]byte]cipher.AEAD
	chains   map[[16]byte]*writerChain
	accepted map[[32]byte]struct{}
	replica  *syncmerge.Replica
}

// NewReceiver starts an empty replica with a copy of the supplied keys.
func NewReceiver(spaceID [16]byte, epoch uint64, epochKey []byte, signers map[[16]byte]ed25519.PublicKey) *Receiver {
	trusted := make(map[[16]byte]ed25519.PublicKey, len(signers))
	for deviceID, key := range signers {
		trusted[deviceID] = bytes.Clone(key)
	}
	return &Receiver{
		spaceID: spaceID, epoch: epoch, epochKey: bytes.Clone(epochKey), signers: trusted,
		aeads:  make(map[[16]byte]cipher.AEAD, len(trusted)),
		chains: make(map[[16]byte]*writerChain), accepted: make(map[[32]byte]struct{}),
		replica: syncmerge.New(0),
	}
}

// Clone returns an independent copy of the receiver state.
func (r *Receiver) Clone() *Receiver {
	trusted := make(map[[16]byte]ed25519.PublicKey, len(r.signers))
	for deviceID, key := range r.signers {
		trusted[deviceID] = bytes.Clone(key)
	}
	aeads := make(map[[16]byte]cipher.AEAD, len(r.aeads))
	for deviceID, aead := range r.aeads {
		aeads[deviceID] = aead
	}
	chains := make(map[[16]byte]*writerChain, len(r.chains))
	for deviceID, chain := range r.chains {
		seen := make(map[uint64][32]byte, len(chain.seen))
		for seq, digest := range chain.seen {
			seen[seq] = digest
		}
		chains[deviceID] = &writerChain{seq: chain.seq, hash: chain.hash, seen: seen}
	}
	accepted := make(map[[32]byte]struct{}, len(r.accepted))
	for digest := range r.accepted {
		accepted[digest] = struct{}{}
	}
	return &Receiver{
		spaceID:  r.spaceID,
		epoch:    r.epoch,
		epochKey: bytes.Clone(r.epochKey),
		signers:  trusted,
		aeads:    aeads,
		chains:   chains,
		accepted: accepted,
		replica:  r.replica.Clone(),
	}
}

// Close wipes sensitive key and record data held by the receiver.
func (r *Receiver) Close() {
	if r == nil {
		return
	}
	clear(r.epochKey)
	r.epochKey = nil
	clear(r.aeads)
	r.replica.Clear()
}

// Snapshot returns a deep copy of the current record versions.
func (r *Receiver) Snapshot() []syncmerge.Record { return r.replica.Snapshot() }

// Receive verifies a wire envelope and applies it when its dependencies are present.
// On Waiting, the caller retains the wire bytes and retries after receiving dependencies.
func (r *Receiver) Receive(wire []byte) syncmerge.Outcome {
	v, err := r.decodeAndVerify(wire)
	if err != nil {
		return syncmerge.Outcome{Status: syncmerge.Rejected, Err: err}
	}
	defer clear(v.op.Data)
	return r.applyVerified(v)
}

func (r *Receiver) openEnvelope(envelope Envelope) ([]byte, error) {
	if err := envelope.validate(); err != nil {
		return nil, err
	}
	header := envelope.Header
	if header.SpaceID != r.spaceID || header.Epoch != r.epoch {
		return nil, errors.New("change envelope belongs to a different space or epoch")
	}
	signer, ok := r.signers[header.DeviceID]
	if !ok {
		return nil, errors.New("unknown change envelope signer")
	}
	if len(signer) != ed25519.PublicKeySize {
		return nil, errors.New("invalid change signer public key length")
	}
	signed, err := changeSignatureInput(envelope)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(signer, signed, envelope.Signature[:]) {
		return nil, errChangeSignature
	}
	aead, ok := r.aeads[header.DeviceID]
	if !ok {
		aead, err = changeAEAD(header, r.epochKey)
		if err != nil {
			return nil, err
		}
		if r.aeads == nil {
			r.aeads = make(map[[16]byte]cipher.AEAD)
		}
		r.aeads[header.DeviceID] = aead
	}
	aad, err := changeAAD(header)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nil, envelope.Ciphertext, aad)
	if err != nil {
		return nil, errChangeDecrypt
	}
	return plaintext, nil
}

func (r *Receiver) decodeAndVerify(wire []byte) (verifiedEnvelope, error) {
	envelope, err := Parse(wire)
	if err != nil {
		return verifiedEnvelope{}, err
	}
	plaintext, err := r.openEnvelope(envelope)
	if err != nil {
		return verifiedEnvelope{}, err
	}
	digest := sha256.Sum256(wire)
	op, parents, err := decodeOperation(plaintext, envelope.Header.DeviceID, digest)
	clear(plaintext)
	if err != nil {
		return verifiedEnvelope{}, err
	}
	return verifiedEnvelope{header: envelope.Header, digest: digest, op: op, parents: parents}, nil
}

func (r *Receiver) applyVerified(v verifiedEnvelope) syncmerge.Outcome {
	header := v.header
	digest := v.digest
	op := v.op
	chain := r.chains[header.DeviceID]
	if chain == nil {
		chain = &writerChain{seen: make(map[uint64][32]byte)}
		r.chains[header.DeviceID] = chain
	}
	if seen, ok := chain.seen[header.Seq]; ok && seen != digest {
		return syncmerge.Outcome{ID: op.ID, Status: syncmerge.Rejected, Err: ErrChangeFork}
	}
	if header.Seq <= chain.seq {
		return syncmerge.Outcome{ID: op.ID, Status: syncmerge.Applied}
	}
	ready := header.Seq == chain.seq+1
	if ready && header.PrevHash != chain.hash {
		return syncmerge.Outcome{ID: op.ID, Status: syncmerge.Rejected, Err: errors.New("change previous hash does not match writer chain")}
	}
	for _, parent := range v.parents {
		if _, ok := r.accepted[parent]; !ok {
			ready = false
			break
		}
	}
	if !ready {
		chain.seen[header.Seq] = digest
		return syncmerge.Outcome{ID: op.ID, Status: syncmerge.Waiting}
	}
	result := r.replica.Apply(op).Outcome
	if result.Status == syncmerge.Applied {
		chain.seq, chain.hash = header.Seq, digest
		chain.seen[header.Seq] = digest
		r.accepted[digest] = struct{}{}
	}
	return result
}

func decodeOperation(plaintext []byte, author [16]byte, digest [32]byte) (syncmerge.Operation, [][32]byte, error) {
	var payload changePayload
	if err := payloadDecMode.Unmarshal(plaintext, &payload); err != nil {
		return syncmerge.Operation{}, nil, fmt.Errorf("decode change payload: %w", err)
	}
	canonical, err := encMode.Marshal(payload)
	if err != nil {
		return syncmerge.Operation{}, nil, err
	}
	if !bytes.Equal(plaintext, canonical) {
		return syncmerge.Operation{}, nil, errors.New("invalid canonical change payload")
	}
	action, err := payload.validate()
	if err != nil {
		return syncmerge.Operation{}, nil, err
	}
	op := syncmerge.Operation{
		ID: hex.EncodeToString(digest[:]), AuthorID: hex.EncodeToString(author[:]),
		RecordID: hex.EncodeToString(payload.RecordID[:]), Action: action, Data: payload.Data,
	}
	for _, parent := range payload.Parents {
		if parent == digest {
			return syncmerge.Operation{}, nil, syncmerge.ErrInvalidParent
		}
		op.Parents = append(op.Parents, hex.EncodeToString(parent[:]))
	}
	return op, payload.Parents, nil
}
