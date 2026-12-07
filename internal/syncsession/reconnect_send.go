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
	saved  replicastore.ReconnectSendConfirmation
	source reconnectSourceID
}

// Confirmation records the owner's explicit agreement to send the displayed queue.
func (p ReconnectSendPreview) Confirmation() ReconnectSendConfirmation { return p.confirmation }

// PrepareReconnectSend validates the persisted merge and exact source prefix.
func PrepareReconnectSend(ctx context.Context, store reconnectMergeReader, confirmed replicastore.ExchangeContext, log ReconnectLog) (ReconnectSendPreview, error) {
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return ReconnectSendPreview{}, err
	}
	return prepareReconnectSendView(ctx, store.Identity(), view, confirmed, log)
}

func prepareReconnectSendView(ctx context.Context, identity [16]byte, view replicastore.ExchangeView, confirmed replicastore.ExchangeContext, log ReconnectLog) (ReconnectSendPreview, error) {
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
	return reconnectSendPreview(identity, view, confirmed, log)
}

// PrepareAppliedReconnectSend needs no further network read: the opaque review
// must be exactly the receipt just applied from this source. Session opening
// still re-reads HTTPS before consuming separate send consent.
func PrepareAppliedReconnectSend(ctx context.Context, store reconnectMergeReader, confirmed replicastore.ExchangeContext, source ReconnectLog, review ReconnectMergePreview) (ReconnectSendPreview, error) {
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return ReconnectSendPreview{}, err
	}
	if err := replicastore.CheckReconnectMerge(view, confirmed); err != nil {
		return ReconnectSendPreview{}, err
	}
	id, err := reconnectSource(source, confirmed.Binding)
	if err != nil {
		return ReconnectSendPreview{}, err
	}
	owner := review.confirmation
	if owner.replicaID != store.Identity() || owner.binding != confirmed.Binding || owner.source != id || owner.receipt != *view.State.ReconnectMergeReceipt {
		return ReconnectSendPreview{}, replicastore.ErrReconnectConfirmation
	}
	return reconnectSendPreview(store.Identity(), view, confirmed, source)
}

func reconnectSendPreview(identity [16]byte, view replicastore.ExchangeView, confirmed replicastore.ExchangeContext, log ReconnectLog) (ReconnectSendPreview, error) {
	e := view.State
	hash, count := replicastore.ReconnectQueueHash(e)
	source, err := reconnectSource(log, confirmed.Binding)
	if err != nil {
		return ReconnectSendPreview{}, err
	}
	return ReconnectSendPreview{Operations: count, confirmation: ReconnectSendConfirmation{saved: replicastore.ReconnectSendConfirmation{
		ReplicaID: identity, Binding: e.Binding, Generation: view.Generation, Cursor: e.Cursor, Receipt: *e.ReconnectMergeReceipt, QueueHash: hash,
	}, source: source}}, nil
}

type reconnectSendStore interface {
	ExchangeStore
	replicaIdentity
	ResumeReconnectMerge(context.Context, replicastore.ExchangeContext, replicastore.ReconnectSendConfirmation, [16]byte) error
}

// NewReviewedMergeSession consumes separate send consent and returns a locked,
// disabled session. No transport requests occur until an authorized explicit RunOnce.
func NewReviewedMergeSession(ctx context.Context, store reconnectSendStore, confirmed replicastore.ExchangeContext, log *syncrelay.Log, owner ReconnectSendConfirmation, factory func(*syncrelay.Log) (Relay, error)) (*Session, error) {
	return newReviewedMergeSession(ctx, store, confirmed, log, owner, func() (Relay, error) {
		if factory == nil {
			return nil, ErrReconnectRelayLog
		}
		return factory(log)
	})
}

// NewReviewedMergeHTTPSSession repeats receipt, queue and HTTPS prefix checks;
// it returns a disabled, locked session using that exact client.
func NewReviewedMergeHTTPSSession(ctx context.Context, store reconnectSendStore, confirmed replicastore.ExchangeContext, client *syncrelay.Client, owner ReconnectSendConfirmation) (*Session, error) {
	return newReviewedMergeSession(ctx, store, confirmed, client, owner, func() (Relay, error) { return client, nil })
}

func newReviewedMergeSession(ctx context.Context, store reconnectSendStore, confirmed replicastore.ExchangeContext, log ReconnectLog, owner ReconnectSendConfirmation, factory func() (Relay, error)) (*Session, error) {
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
	return openReconnectSession(ctx, store, confirmed, view.State, factory, func(id [16]byte) error {
		return store.ResumeReconnectMerge(ctx, confirmed, owner.saved, id)
	})
}
