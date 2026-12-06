package syncsession

import (
	"context"
	"password-saver/internal/replicastore"
)

// NewStoredSession restores a confirmed binding without starting transport.
// A disconnected binding requires its reviewed reconnect constructor instead.
func NewStoredSession(ctx context.Context, store *replicastore.Store, confirmed replicastore.ExchangeContext, relay Relay) (*Session, error) {
	v, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return nil, err
	}
	if v.State == nil {
		return nil, replicastore.ErrExchangeMode
	}
	if v.State.Disconnected {
		return nil, replicastore.ErrExchangeDisconnected
	}
	s := NewSession(store, confirmed, relay)
	if v.State.ActivatedRemoval != nil {
		s.removalID = v.State.ActivatedRemoval.ID
	}
	s.reconnectID = v.State.ReconnectID
	return s, nil
}
