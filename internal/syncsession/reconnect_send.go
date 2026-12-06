package syncsession

import (
	"context"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncrelay"
)

// ReconnectSendPreview describes the exact queue requiring a separate owner decision.
type ReconnectSendPreview struct {
	Operations   int
	confirmation ReconnectSendConfirmation
}

// ReconnectSendConfirmation is independent of ReconnectMergeConfirmation.
type ReconnectSendConfirmation struct {
	saved replicastore.ReconnectSendConfirmation
}

// Confirmation records the owner's explicit agreement to send the displayed queue.
func (p ReconnectSendPreview) Confirmation() ReconnectSendConfirmation { return p.confirmation }

// PrepareReconnectSend validates the persisted merge and the exact local relay prefix.
func PrepareReconnectSend(ctx context.Context, store reconnectMergeReader, confirmed replicastore.ExchangeContext, log *syncrelay.Log) (ReconnectSendPreview, error) {
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return ReconnectSendPreview{}, err
	}
	return prepareReconnectSendView(ctx, store.Identity(), view, confirmed, log)
}

func prepareReconnectSendView(ctx context.Context, identity [16]byte, view replicastore.ExchangeView, confirmed replicastore.ExchangeContext, log *syncrelay.Log) (ReconnectSendPreview, error) {
	if err := replicastore.CheckReconnectMerge(view, confirmed); err != nil {
		return ReconnectSendPreview{}, err
	}
	e := view.State
	if log == nil {
		return ReconnectSendPreview{}, ErrReconnectRelayLog
	}
	plan, _, _, err := collectReconnectMerge(ctx, e, log, e.Cursor)
	if err != nil {
		return ReconnectSendPreview{}, err
	}
	if plan.relayHash != e.ReconnectMergeReceipt.RelayHash {
		return ReconnectSendPreview{}, replicastore.ErrReconnectConfirmation
	}
	hash, count := replicastore.ReconnectQueueHash(e)
	return ReconnectSendPreview{Operations: count, confirmation: ReconnectSendConfirmation{saved: replicastore.ReconnectSendConfirmation{
		ReplicaID: identity, Binding: e.Binding, Generation: view.Generation, Cursor: e.Cursor, Receipt: *e.ReconnectMergeReceipt, QueueHash: hash,
	}}}, nil
}

type reconnectSendStore interface {
	ExchangeStore
	replicaIdentity
	ResumeReconnectMerge(context.Context, replicastore.ExchangeContext, replicastore.ReconnectSendConfirmation, [16]byte) error
}

// NewReviewedMergeSession consumes separate send consent and returns a locked,
// disabled session. No transport requests occur until an authorized explicit RunOnce.
func NewReviewedMergeSession(ctx context.Context, store reconnectSendStore, confirmed replicastore.ExchangeContext, log *syncrelay.Log, owner ReconnectSendConfirmation, factory func(*syncrelay.Log) (Relay, error)) (*Session, error) {
	if owner.saved.ReplicaID == [16]byte{} || owner.saved.ReplicaID != store.Identity() || owner.saved.Binding != confirmed.Binding {
		return nil, replicastore.ErrReconnectConfirmation
	}
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return nil, err
	}
	if view.Generation != owner.saved.Generation {
		return nil, replicastore.ErrGeneration
	}
	preview, err := prepareReconnectSendView(ctx, store.Identity(), view, confirmed, log)
	if err != nil {
		return nil, err
	}
	if preview.confirmation != owner {
		return nil, replicastore.ErrReconnectConfirmation
	}
	return newReconnectSession(ctx, store, confirmed, log, view.State, factory, func(id [16]byte) error {
		return store.ResumeReconnectMerge(ctx, confirmed, owner.saved, id)
	})
}
