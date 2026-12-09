package syncwire

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"

	"password-saver/internal/syncmerge"
)

const (
	maxReplayPending      = 64
	maxReplayPendingBytes = 256 << 10
)

// ErrReplayPendingLimit indicates that the unresolved envelopes exceed a replay quota.
var ErrReplayPendingLimit = errors.New("replay pending envelope quota exceeded")

// ErrReplayPending indicates that unresolved envelopes remain after replay.
var ErrReplayPending = errors.New("replay has unresolved envelopes")

// WriterHead records the last accepted sequence and envelope hash in the new epoch.
type WriterHead struct {
	Seq  uint64
	Hash [32]byte
}

// ReplayResult owns the restored snapshot, writer heads and exact unresolved bytes.
type ReplayResult struct {
	Snapshot []syncmerge.Record
	Heads    map[[16]byte]WriterHead
	Pending  [][]byte
}

// Replay restores an authenticated checkpoint and submits the journal in order.
// It retries waiting envelopes after progress and returns a zero result on error.
func Replay(checkpoint []byte, journal [][]byte, spaceID [16]byte, epoch uint64, epochKey []byte, signers map[[16]byte]ed25519.PublicKey) (ReplayResult, error) {
	return ReplayValidated(checkpoint, journal, spaceID, epoch, epochKey, signers, nil)
}

// ReplayValidated restores an authenticated checkpoint, replays the journal in
// a single cryptographic pass, and validates all snapshot and journal Put
// payloads (including waiting envelopes) when validate is non-nil.
func ReplayValidated(checkpoint []byte, journal [][]byte, spaceID [16]byte, epoch uint64, epochKey []byte, signers map[[16]byte]ed25519.PublicKey, validate func(recordID string, data []byte) error) (ReplayResult, error) {
	state, err := NewReplayState(checkpoint, spaceID, epoch, epochKey, signers)
	if err != nil {
		return ReplayResult{}, err
	}
	defer state.Close()
	for _, wire := range journal {
		if err := state.Append(wire); err != nil {
			return ReplayResult{}, err
		}
	}
	if validate != nil {
		if err := state.ValidateAll(validate); err != nil {
			return ReplayResult{}, err
		}
	}
	return state.Result(), nil
}

// ReplayCheckpoint replays the journal and exports its accepted history.
// It rejects unresolved envelopes so a transition cannot drop pending changes.
func ReplayCheckpoint(checkpoint []byte, journal [][]byte, spaceID [16]byte, epoch uint64, epochKey []byte, signers map[[16]byte]ed25519.PublicKey) ([]byte, error) {
	state, err := NewReplayState(checkpoint, spaceID, epoch, epochKey, signers)
	if err != nil {
		return nil, err
	}
	defer state.Close()
	for _, wire := range journal {
		if err := state.Append(wire); err != nil {
			return nil, err
		}
	}
	if len(state.queue.envelopes) > 0 {
		return nil, ErrReplayPending
	}
	return state.receiver.MarshalCheckpoint()
}

type putPayload struct {
	recordID string
	data     []byte
}

// ReplayState retains an authenticated checkpoint replay so callers can append
// new journal envelopes incrementally without re-verifying prior history.
// Callers must serialize access and call Close when finished.
type ReplayState struct {
	receiver    *Receiver
	queue       replayQueue
	count       int
	journalPuts []putPayload
}

// NewReplayState restores checkpoint into an incremental replay state.
func NewReplayState(checkpoint []byte, spaceID [16]byte, epoch uint64, epochKey []byte, signers map[[16]byte]ed25519.PublicKey) (*ReplayState, error) {
	receiver, err := RestoreCheckpoint(checkpoint, spaceID, epoch, epochKey, signers)
	if err != nil {
		return nil, err
	}
	return &ReplayState{
		receiver: receiver,
		queue:    replayQueue{ids: make(map[string]struct{})},
	}, nil
}

// Append verifies and applies one wire envelope, retrying cached waiting
// envelopes without re-running signature verification or decryption.
func (s *ReplayState) Append(wire []byte) error {
	s.count++
	pos := s.count
	v, err := s.receiver.decodeAndVerify(wire)
	if err != nil {
		return fmt.Errorf("replay envelope %d: %w", pos, err)
	}
	var putCopy []byte
	if v.op.Action == syncmerge.Put {
		putCopy = bytes.Clone(v.op.Data)
	}
	before := len(s.receiver.accepted)
	outcome := s.receiver.applyVerified(v)
	switch outcome.Status {
	case syncmerge.Waiting:
		if err := s.queue.hold(pos, wire, outcome.ID, v); err != nil {
			clear(v.op.Data)
			clear(putCopy)
			return fmt.Errorf("replay envelope %d: %w", pos, err)
		}
	case syncmerge.Applied:
		clear(v.op.Data)
		if len(s.receiver.accepted) > before {
			if err := s.queue.retry(s.receiver); err != nil {
				clear(putCopy)
				return err
			}
		}
	default:
		clear(v.op.Data)
		clear(putCopy)
		return fmt.Errorf("replay envelope %d: %w", pos, outcome.Err)
	}
	if v.op.Action == syncmerge.Put {
		s.journalPuts = append(s.journalPuts, putPayload{recordID: v.op.RecordID, data: putCopy})
	}
	return nil
}

// ValidateAll checks every active snapshot Put version and every journal Put
// operation (including waiting or superseded entries) without repeating crypto.
func (s *ReplayState) ValidateAll(validate func(recordID string, data []byte) error) error {
	if validate == nil {
		return nil
	}
	for _, record := range s.receiver.Snapshot() {
		for _, version := range record.Versions {
			if version.Action != syncmerge.Delete {
				if err := validate(record.ID, version.Data); err != nil {
					return err
				}
			}
		}
	}
	for _, p := range s.journalPuts {
		if err := validate(p.recordID, p.data); err != nil {
			return err
		}
	}
	return nil
}

// WriterSeq returns the highest accepted sequence number for deviceID.
func (s *ReplayState) WriterSeq(deviceID [16]byte) uint64 {
	if s == nil || s.receiver == nil {
		return 0
	}
	if chain := s.receiver.chains[deviceID]; chain != nil {
		return chain.seq
	}
	return 0
}

// Result exports a detached ReplayResult snapshot from the current state.
func (s *ReplayState) Result() ReplayResult {
	result := ReplayResult{Snapshot: s.receiver.Snapshot(), Heads: make(map[[16]byte]WriterHead, len(s.receiver.chains))}
	for writer, chain := range s.receiver.chains {
		if chain.seq > 0 {
			result.Heads[writer] = WriterHead{Seq: chain.seq, Hash: chain.hash}
		}
	}
	if len(s.queue.envelopes) > 0 {
		result.Pending = make([][]byte, 0, len(s.queue.envelopes))
		for _, pending := range s.queue.envelopes {
			result.Pending = append(result.Pending, bytes.Clone(pending.wire))
		}
	}
	return result
}

// Clone returns an independent deep copy of the replay state.
func (s *ReplayState) Clone() *ReplayState {
	cloned := &ReplayState{
		receiver:    s.receiver.Clone(),
		count:       s.count,
		journalPuts: make([]putPayload, len(s.journalPuts)),
		queue: replayQueue{
			envelopes: make([]pendingEnvelope, len(s.queue.envelopes)),
			ids:       make(map[string]struct{}, len(s.queue.ids)),
			size:      s.queue.size,
		},
	}
	for i, p := range s.journalPuts {
		cloned.journalPuts[i] = putPayload{recordID: p.recordID, data: bytes.Clone(p.data)}
	}
	for id := range s.queue.ids {
		cloned.queue.ids[id] = struct{}{}
	}
	for i, pe := range s.queue.envelopes {
		v := pe.verified
		v.op.Data = bytes.Clone(v.op.Data)
		v.op.Parents = append([]string(nil), v.op.Parents...)
		v.parents = append([][32]byte(nil), v.parents...)
		cloned.queue.envelopes[i] = pendingEnvelope{
			position: pe.position,
			wire:     bytes.Clone(pe.wire),
			verified: v,
		}
	}
	return cloned
}

// Close wipes sensitive plaintext and key material held by the replay state.
func (s *ReplayState) Close() {
	if s == nil {
		return
	}
	s.queue.clearPending()
	for i := range s.journalPuts {
		clear(s.journalPuts[i].data)
		s.journalPuts[i].data = nil
	}
	s.journalPuts = nil
	s.receiver.Close()
}

type pendingEnvelope struct {
	position int
	wire     []byte
	verified verifiedEnvelope
}

type replayQueue struct {
	envelopes []pendingEnvelope
	ids       map[string]struct{}
	size      int
}

func (q *replayQueue) clearPending() {
	for i := range q.envelopes {
		clear(q.envelopes[i].verified.op.Data)
		q.envelopes[i].verified.op.Data = nil
	}
	clear(q.envelopes)
	q.envelopes = nil
	clear(q.ids)
	q.size = 0
}

func (q *replayQueue) hold(position int, wire []byte, id string, verified verifiedEnvelope) error {
	if _, duplicate := q.ids[id]; duplicate {
		clear(verified.op.Data)
		return nil
	}
	if len(q.envelopes) >= maxReplayPending || len(wire) > maxReplayPendingBytes-q.size {
		return ErrReplayPendingLimit
	}
	q.envelopes = append(q.envelopes, pendingEnvelope{position: position, wire: bytes.Clone(wire), verified: verified})
	q.ids[id] = struct{}{}
	q.size += len(wire)
	return nil
}

func (q *replayQueue) retry(receiver *Receiver) error {
	for len(q.envelopes) > 0 {
		waiting := q.envelopes[:0]
		for _, pending := range q.envelopes {
			outcome := receiver.applyVerified(pending.verified)
			switch outcome.Status {
			case syncmerge.Waiting:
				waiting = append(waiting, pending)
			case syncmerge.Applied:
				clear(pending.verified.op.Data)
				delete(q.ids, outcome.ID)
				q.size -= len(pending.wire)
			default:
				return fmt.Errorf("retry envelope %d: %w", pending.position, outcome.Err)
			}
		}
		if len(waiting) == len(q.envelopes) {
			break
		}
		clear(q.envelopes[len(waiting):])
		q.envelopes = waiting
	}
	return nil
}
