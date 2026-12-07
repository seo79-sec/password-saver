package syncsession

import (
	"context"

	"password-saver/internal/replicastore"
)

// ApplyReconnectReview repeats the read-only review before applying it. A queue
// absent from the prefix uses merge consent; complete echoes use normal catch-up.
// Both routes leave the replica disconnected and require separate session consent.
func ApplyReconnectReview(ctx context.Context, store interface {
	reconnectMergeStore
	reconnectSuffixStore
}, confirmed replicastore.ExchangeContext, remote ReconnectCheckpoint, source ReconnectLog, review ReconnectMergePreview) error {
	owner := review.confirmation
	if owner.replicaID != store.Identity() || owner.binding != confirmed.Binding || owner.receipt.CheckpointHash != remote.CheckpointHash {
		return replicastore.ErrReconnectConfirmation
	}
	if review.Unsent > 0 {
		return ApplyReconnectMerge(ctx, store, confirmed, remote, source, owner)
	}
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return err
	}
	retry := owner.advances && view.State != nil && view.Generation == owner.receipt.Generation+1 && view.State.Cursor == owner.receipt.Cursor && view.State.ReconnectConfirmation == nil
	if view.Generation != owner.receipt.Generation && !retry {
		return replicastore.ErrGeneration
	}
	plan, err := prepareReconnectMerge(ctx, view, confirmed, remote, source, owner.receipt.Cursor)
	if err != nil {
		return err
	}
	defer clear(plan.checkpoint)
	id, err := reconnectSource(source, confirmed.Binding)
	if err != nil {
		return err
	}
	if id != owner.source || plan.relayHash != owner.receipt.RelayHash || plan.mergeHash != owner.receipt.MergeHash || plan.unsent != 0 {
		return replicastore.ErrReconnectConfirmation
	}
	if view.State.Cursor == owner.receipt.Cursor && len(plan.incoming) == 0 && plan.sent == view.State.SentSequence {
		return nil
	}
	return store.ApplyReconnectSuffix(ctx, confirmed, view.Generation, view.State.Cursor, owner.receipt.Cursor, plan.sent, plan.incoming)
}

// ConfirmReviewedReconnect pins the ordered prefix from the source-bound review
// after its successful application. It performs only the existing local matched
// checkpoint confirmation; session opening re-reads and checks this saved hash.
func ConfirmReviewedReconnect(ctx context.Context, store interface {
	reconnectConfirmer
	replicaIdentity
}, confirmed replicastore.ExchangeContext, remote ReconnectCheckpoint, source ReconnectLog, review ReconnectMergePreview) error {
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return err
	}
	owner := review.confirmation
	id, err := reconnectSource(source, confirmed.Binding)
	if err != nil {
		return err
	}
	if owner.replicaID == [16]byte{} || owner.replicaID != store.Identity() || owner.binding != confirmed.Binding || owner.source != id || view.State == nil || view.State.Cursor != owner.receipt.Cursor || owner.receipt.CheckpointHash != remote.CheckpointHash {
		return replicastore.ErrReconnectConfirmation
	}
	expected := owner.receipt.Generation
	if owner.advances {
		expected++
	}
	if view.Generation != expected {
		return replicastore.ErrGeneration
	}
	return ConfirmReconnect(ctx, store, confirmed, remote, replicastore.ReconnectConfirmation{Generation: view.Generation, CheckpointHash: remote.CheckpointHash, RelayHash: owner.receipt.RelayHash})
}
