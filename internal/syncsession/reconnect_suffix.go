package syncsession

import (
	"bytes"
	"context"

	"password-saver/internal/replicastore"
)

// ReconnectReconciliation authorizes catching up to the reviewed point and cursor.
type ReconnectReconciliation struct {
	Generation     int64
	CheckpointHash [32]byte
	Cursor         uint64
}

type reconnectSuffixStore interface {
	reconnectReader
	ApplyReconnectSuffix(context.Context, replicastore.ExchangeContext, int64, uint64, uint64, uint64, [][]byte) error
}

// ReconcileReconnect catches up a disconnected replica using a local log that
// the caller has associated with confirmed.Binding. It acknowledges queued
// local envelopes only if each exact envelope is present by the reviewed cursor.
func ReconcileReconnect(ctx context.Context, store reconnectSuffixStore, confirmed replicastore.ExchangeContext, remote ReconnectCheckpoint, log ReconnectLog, owner ReconnectReconciliation) error {
	if owner.Generation < 1 || owner.CheckpointHash == [32]byte{} || owner.CheckpointHash != remote.CheckpointHash {
		return replicastore.ErrReconnectConfirmation
	}
	if log == nil {
		return ErrReconnectRelayLog
	}
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return err
	}
	inspection, _, err := inspectReconnectView(view, confirmed, remote)
	if err != nil {
		return err
	}
	state := view.State
	if state.Removal != nil {
		return ErrRemovalRelayPaused
	}
	if inspection.Pending != 0 {
		return ErrReconnectNotReady
	}
	// Recognize an exact retry after the catch-up commit response was lost.
	applied := view.Generation-1 == owner.Generation && owner.Cursor == state.Cursor &&
		state.ReconnectConfirmation == nil && inspection.Unsent == 0 && inspection.Comparison == ReconnectMatch
	if view.Generation != owner.Generation && !applied {
		return replicastore.ErrGeneration
	}
	advancesCheckpoint := inspection.Comparison == ReconnectMismatch && owner.Cursor > state.Cursor
	if !applied && (owner.Cursor < state.Cursor || (!advancesCheckpoint && inspection.Unsent == 0)) {
		return ErrReconnectNotReady
	}
	plan, relay, journal, err := collectReconnectMerge(ctx, state, log, owner.Cursor)
	if err != nil {
		return err
	}
	if plan.unsent != 0 {
		return ErrReconnectNotReady
	}
	plan, err = replayReconnectMerge(confirmed, state, remote, plan, relay, journal)
	if err != nil {
		return err
	}
	defer clear(plan.checkpoint)
	if !bytes.Equal(plan.checkpoint, remote.Wire) {
		return ErrReconnectCheckpoint
	}
	if applied {
		return nil
	}
	return store.ApplyReconnectSuffix(ctx, confirmed, owner.Generation, state.Cursor, owner.Cursor, plan.sent, plan.incoming)
}
