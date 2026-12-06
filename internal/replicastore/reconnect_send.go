package replicastore

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"math"

	"password-saver/internal/syncwire"
)

// ReconnectSendConfirmation binds consent to the exact remaining local queue.
// It is consumed by ResumeReconnectMerge, independently of merge consent.
type ReconnectSendConfirmation struct {
	ReplicaID  [16]byte
	Binding    ExchangeBinding
	Generation int64
	Cursor     uint64
	Receipt    ReconnectMergeReceipt
	QueueHash  [32]byte
}

// ReconnectQueueHash hashes sequence numbers and length-delimited saved bytes in send order.
func ReconnectQueueHash(e *ExchangeState) ([32]byte, int) {
	h := sha256.New()
	h.Write([]byte("passwordsaver/reconnect-send/v1"))
	count := 0
	for _, entry := range e.Journal {
		if entry.Sequence <= e.SentSequence {
			continue
		}
		h.Write(binary.BigEndian.AppendUint64(nil, entry.Sequence))
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(entry.Wire))))
		h.Write(entry.Wire)
		count++
	}
	var hash [32]byte
	copy(hash[:], h.Sum(nil))
	return hash, count
}

// CheckReconnectMerge verifies the saved receipt against the current replica journal.
func CheckReconnectMerge(view ExchangeView, confirmed ExchangeContext) error {
	e := view.State
	if e == nil || !e.Disconnected || e.Binding != confirmed.Binding {
		return ErrExchange
	}
	if e.Removal != nil {
		return ErrRemovalStaged
	}
	r := e.ReconnectMergeReceipt
	if r == nil || r.Generation < 1 || r.Generation != view.Generation-1 || r.Cursor != e.Cursor ||
		r.CheckpointHash == [32]byte{} || r.RelayHash == [32]byte{} || r.MergeHash == [32]byte{} {
		return ErrReconnectConfirmation
	}
	if _, err := e.replay(confirmed); err != nil {
		return err
	}
	if e.ActivatedRemoval != nil {
		confirmed.Signers = map[[16]byte]ed25519.PublicKey{e.Binding.DeviceID: e.ActivatedRemoval.SigningPub[:]}
	}
	journal := make([][]byte, len(e.Journal))
	for i, entry := range e.Journal {
		journal[i] = entry.Wire
	}
	checkpoint, err := syncwire.ReplayCheckpoint(confirmed.Checkpoint, journal, e.Binding.SpaceID, e.Binding.Epoch, confirmed.EpochKey, confirmed.Signers)
	if err != nil {
		return err
	}
	defer clear(checkpoint)
	if sha256.Sum256(checkpoint) != r.MergeHash {
		return ErrReconnectConfirmation
	}
	return nil
}

// ResumeReconnectMerge atomically consumes send consent and installs a new incarnation.
func (s *Store) ResumeReconnectMerge(ctx context.Context, confirmed ExchangeContext, owner ReconnectSendConfirmation, id [16]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storageError(err)
	}
	defer tx.Rollback()
	identity, generation, data, _, err := s.load(ctx, tx)
	if err != nil {
		return storageError(err)
	}
	if identity != s.identity {
		return ErrAuthentication
	}
	if owner.ReplicaID != identity || owner.Binding != confirmed.Binding {
		return ErrReconnectConfirmation
	}
	if generation != owner.Generation {
		return ErrGeneration
	}
	e := data.Exchange
	if err := CheckReconnectMerge(ExchangeView{Generation: generation, State: e}, confirmed); err != nil {
		return err
	}
	hash, _ := ReconnectQueueHash(e)
	if owner.Cursor != e.Cursor || owner.Receipt != *e.ReconnectMergeReceipt || owner.QueueHash != hash {
		return ErrReconnectConfirmation
	}
	if id == [16]byte{} || id == e.ReconnectID {
		return ErrExchange
	}
	if generation == math.MaxInt64 {
		return ErrLimit
	}
	e.Disconnected, e.ReconnectConfirmation, e.ReconnectMergeReceipt, e.ReconnectID = false, nil, nil, id
	if err := s.write(ctx, tx, generation+1, data); err != nil {
		return storageError(err)
	}
	return s.commit(tx)
}
