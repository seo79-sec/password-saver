package replicastore

import (
	"context"
	"math"
)

// RebindRelay atomically updates ONLY the RelayURL of an existing confirmed
// exchange binding and adjusts the relay cursor (0 for a new relay log, or the
// previous cursor on rollback), while preserving all accepted records, the
// local unsent journal, SentSequence, and Disconnected state.
func (s *Store) RebindRelay(ctx context.Context, current, next ExchangeBinding, expectedGeneration int64, cursor uint64) error {
	if next.RelayURL == "" ||
		current.SpaceID != next.SpaceID ||
		current.DeviceID != next.DeviceID ||
		current.Epoch != next.Epoch ||
		current.MembershipHash != next.MembershipHash ||
		current.CheckpointHash != next.CheckpointHash {
		return ErrExchange
	}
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
	e := data.Exchange
	if e == nil || e.Binding != current {
		return ErrExchange
	}
	if e.Removal != nil {
		return ErrRemovalStaged
	}
	if generation != expectedGeneration {
		return ErrGeneration
	}
	if generation == math.MaxInt64 {
		return ErrLimit
	}
	e.Binding = next
	e.Cursor = cursor
	e.ReconnectConfirmation = nil
	e.ReconnectMergeReceipt = nil
	if _, err := e.validate(); err != nil {
		return err
	}
	if err := s.write(ctx, tx, generation+1, data); err != nil {
		return storageError(err)
	}
	return s.commit(tx)
}
