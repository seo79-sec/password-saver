package syncsession

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncmerge"
	"password-saver/internal/syncwire"
)

// ReconnectMergeRecord describes a change from the local snapshot to the merged snapshot.
type ReconnectMergeRecord struct {
	ID            string
	Local, Merged ReconnectVersionCounts
}

// ReconnectMergePreview describes an in-memory merge at the reviewed relay cursor.
type ReconnectMergePreview struct {
	Generation     int64
	CheckpointHash [32]byte
	MergeHash      [32]byte
	Cursor         uint64
	// Unsent counts unacknowledged local envelopes absent through Cursor.
	Unsent  int
	Records []ReconnectMergeRecord

	confirmation ReconnectMergeConfirmation
}

// ReconnectMergeConfirmation authorizes applying the exact reviewed merge.
type ReconnectMergeConfirmation struct {
	replicaID [16]byte
	binding   replicastore.ExchangeBinding
	receipt   replicastore.ReconnectMergeReceipt
	source    reconnectSourceID
	advances  bool
}

// Confirmation records the preview the owner has chosen to apply.
func (p ReconnectMergePreview) Confirmation() ReconnectMergeConfirmation {
	return p.confirmation
}

// Advances reports whether applying this review mutates cursor, incoming
// journal envelopes, or acknowledged send sequence.
func (p ReconnectMergePreview) Advances() bool {
	return p.confirmation.advances
}

type reconnectMergeReader interface {
	reconnectReader
	replicaIdentity
}

// PreviewReconnectMerge verifies and previews merging a relay source already associated
// with confirmed.Binding into a disconnected replica with local sends queued.
func PreviewReconnectMerge(ctx context.Context, store reconnectMergeReader, confirmed replicastore.ExchangeContext, remote ReconnectCheckpoint, log ReconnectLog, through uint64) (ReconnectMergePreview, error) {
	return previewReconnectMerge(ctx, store, confirmed, remote, log, through, false)
}

// ReviewReconnect permits a bounded read for either an empty or a queued replica.
// through must be the authenticated cursor returned by ImportReconnectCheckpoint.
func ReviewReconnect(ctx context.Context, store reconnectMergeReader, confirmed replicastore.ExchangeContext, remote ReconnectCheckpoint, log ReconnectLog, through uint64) (ReconnectMergePreview, error) {
	return previewReconnectMerge(ctx, store, confirmed, remote, log, through, true)
}

// ReviewReconnectWithSnapshot performs the same read-only review as ReviewReconnect
// and also returns the in-memory merged snapshot so Go callers can render safe
// per-record conflict metadata without a second network pass. Callers must clear
// Version.Data slices after extracting display-only metadata.
func ReviewReconnectWithSnapshot(ctx context.Context, store reconnectMergeReader, confirmed replicastore.ExchangeContext, remote ReconnectCheckpoint, log ReconnectLog, through uint64) (ReconnectMergePreview, []syncmerge.Record, error) {
	return previewReconnectMergeWithSnapshot(ctx, store, confirmed, remote, log, through, true)
}

func previewReconnectMerge(ctx context.Context, store reconnectMergeReader, confirmed replicastore.ExchangeContext, remote ReconnectCheckpoint, log ReconnectLog, through uint64, allowEmpty bool) (ReconnectMergePreview, error) {
	result, snapshot, err := previewReconnectMergeWithSnapshot(ctx, store, confirmed, remote, log, through, allowEmpty)
	for i := range snapshot {
		for j := range snapshot[i].Versions {
			clear(snapshot[i].Versions[j].Data)
		}
	}
	return result, err
}

func previewReconnectMergeWithSnapshot(ctx context.Context, store reconnectMergeReader, confirmed replicastore.ExchangeContext, remote ReconnectCheckpoint, log ReconnectLog, through uint64, allowEmpty bool) (ReconnectMergePreview, []syncmerge.Record, error) {
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return ReconnectMergePreview{}, nil, err
	}
	plan, err := prepareReconnectMerge(ctx, view, confirmed, remote, log, through)
	if err != nil {
		return ReconnectMergePreview{}, nil, err
	}
	defer clear(plan.checkpoint)
	if !allowEmpty && !plan.hasQueued {
		return ReconnectMergePreview{}, nil, ErrReconnectNotReady
	}

	b := confirmed.Binding
	confirmed = reconnectReplayContext(confirmed, view.State)
	merged, err := syncwire.RestoreCheckpoint(plan.checkpoint, b.SpaceID, b.Epoch+1, confirmed.EpochKey, confirmed.Signers)
	if err != nil {
		return ReconnectMergePreview{}, nil, err
	}
	receipt := replicastore.ReconnectMergeReceipt{
		Generation: view.Generation, CheckpointHash: remote.CheckpointHash, MergeHash: plan.mergeHash, Cursor: through, RelayHash: plan.relayHash,
	}
	source, err := reconnectSource(log, b)
	if err != nil {
		return ReconnectMergePreview{}, nil, err
	}
	result := ReconnectMergePreview{
		Generation: receipt.Generation, CheckpointHash: receipt.CheckpointHash, MergeHash: receipt.MergeHash, Cursor: receipt.Cursor,
		Unsent: plan.unsent,
		confirmation: ReconnectMergeConfirmation{replicaID: store.Identity(), binding: b, receipt: receipt, source: source,
			advances: len(plan.incoming) > 0 || plan.sent != view.State.SentSequence || through != view.State.Cursor},
	}
	snapshot := merged.Snapshot()
	for _, change := range diffReconnectRecords(view.Snapshot, snapshot) {
		result.Records = append(result.Records, ReconnectMergeRecord{ID: change.ID, Local: change.Local, Merged: change.Remote})
	}
	return result, snapshot, nil
}

type reconnectMergeStore interface {
	reconnectMergeReader
	ApplyReconnectMerge(context.Context, replicastore.ExchangeContext, replicastore.ReconnectMergeReceipt, uint64, uint64, [][]byte) error
}

// ApplyReconnectMerge verifies the approved merge again and records its new
// incoming envelopes and contiguous local acknowledgements without reconnecting.
func ApplyReconnectMerge(ctx context.Context, store reconnectMergeStore, confirmed replicastore.ExchangeContext, remote ReconnectCheckpoint, log ReconnectLog, owner ReconnectMergeConfirmation) error {
	receipt := owner.receipt
	if owner.replicaID == [16]byte{} || owner.replicaID != store.Identity() || owner.binding != confirmed.Binding ||
		receipt.Generation < 1 || receipt.CheckpointHash != remote.CheckpointHash {
		return replicastore.ErrReconnectConfirmation
	}
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return err
	}
	state := view.State
	retry := state != nil && view.Generation-1 == receipt.Generation &&
		state.ReconnectMergeReceipt != nil && *state.ReconnectMergeReceipt == receipt
	if view.Generation != receipt.Generation && !retry {
		return replicastore.ErrGeneration
	}
	plan, err := prepareReconnectMerge(ctx, view, confirmed, remote, log, receipt.Cursor)
	if err != nil {
		return err
	}
	defer clear(plan.checkpoint)
	source, err := reconnectSource(log, confirmed.Binding)
	if err != nil {
		return err
	}
	if source != owner.source || plan.mergeHash != receipt.MergeHash || plan.relayHash != receipt.RelayHash {
		return replicastore.ErrReconnectConfirmation
	}
	if !retry && !plan.hasQueued {
		return ErrReconnectNotReady
	}
	return store.ApplyReconnectMerge(ctx, confirmed, receipt, state.Cursor, plan.sent, plan.incoming)
}

type reconnectMergePlan struct {
	incoming   [][]byte
	checkpoint []byte
	mergeHash  [32]byte
	relayHash  [32]byte
	sent       uint64
	unsent     int
	hasQueued  bool
}

func prepareReconnectMerge(ctx context.Context, view replicastore.ExchangeView, confirmed replicastore.ExchangeContext, remote ReconnectCheckpoint, log ReconnectLog, through uint64) (reconnectMergePlan, error) {
	state := view.State
	if _, err := restoreReconnectCheckpoint(state, confirmed, remote); err != nil {
		return reconnectMergePlan{}, err
	}
	if state.Removal != nil {
		return reconnectMergePlan{}, ErrRemovalRelayPaused
	}
	if log == nil || through < state.Cursor {
		return reconnectMergePlan{}, ErrReconnectRelayLog
	}
	plan, relay, journal, err := collectReconnectMerge(ctx, state, log, through)
	if err != nil {
		return reconnectMergePlan{}, err
	}
	return replayReconnectMerge(confirmed, state, remote, plan, relay, journal)
}

func replayReconnectMerge(confirmed replicastore.ExchangeContext, state *replicastore.ExchangeState, remote ReconnectCheckpoint, plan reconnectMergePlan, relay, journal [][]byte) (reconnectMergePlan, error) {
	b := confirmed.Binding
	confirmed = reconnectReplayContext(confirmed, state)
	checkpoint, err := syncwire.ReplayCheckpoint(confirmed.Checkpoint, relay, b.SpaceID, b.Epoch, confirmed.EpochKey, confirmed.Signers)
	if err != nil {
		return reconnectMergePlan{}, err
	}
	defer clear(checkpoint)
	if !bytes.Equal(checkpoint, remote.Wire) {
		return reconnectMergePlan{}, ErrReconnectCheckpoint
	}
	plan.checkpoint, err = syncwire.ReplayCheckpoint(confirmed.Checkpoint, journal, b.SpaceID, b.Epoch, confirmed.EpochKey, confirmed.Signers)
	if err != nil {
		return reconnectMergePlan{}, err
	}
	plan.mergeHash = sha256.Sum256(plan.checkpoint)
	return plan, nil
}

func collectReconnectMerge(ctx context.Context, state *replicastore.ExchangeState, log ReconnectLog, through uint64) (reconnectMergePlan, [][]byte, [][]byte, error) {
	relay, relayHash, err := readReconnectPrefix(ctx, log, state.Binding, through)
	if err != nil {
		return reconnectMergePlan{}, nil, nil, err
	}
	seen := make(map[string]struct{}, len(state.Journal))
	queued := make(map[string]uint64)
	journal := make([][]byte, 0, len(state.Journal))
	journalBytes := 0
	for _, saved := range state.Journal {
		key := string(saved.Wire)
		seen[key] = struct{}{}
		journal = append(journal, saved.Wire)
		journalBytes += len(saved.Wire)
		if saved.Sequence > state.SentSequence {
			queued[key] = saved.Sequence
		}
	}
	plan := reconnectMergePlan{sent: state.SentSequence, hasQueued: len(queued) != 0, relayHash: relayHash}
	echoes := make(map[uint64]bool)
	for index, wire := range relay {
		key := string(wire)
		if _, known := seen[key]; !known {
			if uint64(index+1) <= state.Cursor {
				return reconnectMergePlan{}, nil, nil, fmt.Errorf("%w: unexpected envelope at position %d", ErrReconnectRelayLog, index+1)
			}
			if len(journal) == replicastore.MaxExchangeEnvelopes || len(wire) > replicastore.MaxExchangeWireBytes-journalBytes {
				return reconnectMergePlan{}, nil, nil, replicastore.ErrLimit
			}
			seen[key] = struct{}{}
			plan.incoming = append(plan.incoming, wire)
			journal = append(journal, wire)
			journalBytes += len(wire)
		}
		if sequence, ok := queued[key]; ok {
			echoes[sequence] = true
		}
	}
	for echoes[plan.sent+1] {
		plan.sent++
	}
	plan.unsent = len(queued) - len(echoes)
	return plan, relay, journal, nil
}
