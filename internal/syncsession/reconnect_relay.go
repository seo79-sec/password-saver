package syncsession

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncwire"
)

// ErrReconnectRelayLog indicates that the relay prefix cannot be verified.
var ErrReconnectRelayLog = errors.New("relay log does not match the reconnect cursor")

type replicaIdentity interface {
	Identity() [16]byte
}

// ReconnectRelayVerification records the exact local state and relay log verified.
type ReconnectRelayVerification struct {
	replicaID    [16]byte
	log          ReconnectLog
	relayHash    [32]byte
	binding      replicastore.ExchangeBinding
	generation   int64
	cursor       uint64
	confirmation replicastore.ReconnectConfirmation
}

// VerifyReconnectRelayLog verifies a source already associated by the caller
// with the confirmed binding. Entries after the saved cursor are left for Pull.
func VerifyReconnectRelayLog(ctx context.Context, store reconnectReader, confirmed replicastore.ExchangeContext, log ReconnectLog) (ReconnectRelayVerification, error) {
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return ReconnectRelayVerification{}, err
	}
	state := view.State
	if state == nil || !state.Disconnected {
		return ReconnectRelayVerification{}, ErrReconnectRequiresDisconnect
	}
	if state.Binding != confirmed.Binding {
		return ReconnectRelayVerification{}, replicastore.ErrExchange
	}
	saved := state.ReconnectConfirmation
	if saved == nil || saved.Generation < 1 || view.Generation-1 != saved.Generation ||
		saved.CheckpointHash == [32]byte{} {
		return ReconnectRelayVerification{}, replicastore.ErrReconnectConfirmation
	}
	if len(view.Pending) != 0 {
		return ReconnectRelayVerification{}, ErrReconnectNotReady
	}
	seen := make(map[string]struct{}, len(state.Journal))
	for _, entry := range state.Journal {
		if entry.Sequence > state.SentSequence {
			return ReconnectRelayVerification{}, ErrReconnectNotReady
		}
		seen[string(entry.Wire)] = struct{}{}
	}
	wires, hash, err := readReconnectPrefix(ctx, log, state.Binding, state.Cursor)
	if err != nil {
		return ReconnectRelayVerification{}, err
	}
	if saved.RelayHash != [32]byte{} && saved.RelayHash != hash {
		return ReconnectRelayVerification{}, replicastore.ErrReconnectConfirmation
	}
	for _, wire := range wires {
		if _, ok := seen[string(wire)]; !ok {
			return ReconnectRelayVerification{}, ErrReconnectRelayLog
		}
	}
	c := reconnectReplayContext(confirmed, state)
	checkpoint, err := syncwire.ReplayCheckpoint(c.Checkpoint, wires, c.Binding.SpaceID, c.Binding.Epoch, c.EpochKey, c.Signers)
	if err != nil {
		return ReconnectRelayVerification{}, err
	}
	defer clear(checkpoint)
	local, err := replayRemovalCheckpoint(c, state)
	if err != nil {
		return ReconnectRelayVerification{}, err
	}
	defer clear(local)
	if sha256.Sum256(checkpoint) != saved.CheckpointHash || sha256.Sum256(local) != saved.CheckpointHash {
		return ReconnectRelayVerification{}, ErrReconnectCheckpoint
	}
	var replicaID [16]byte
	if replica, ok := store.(replicaIdentity); ok {
		replicaID = replica.Identity()
	}
	return ReconnectRelayVerification{replicaID: replicaID, log: log, binding: state.Binding, generation: view.Generation,
		cursor: state.Cursor, confirmation: *saved, relayHash: hash}, nil
}

func verifyReconnectRelayPrefix(ctx context.Context, list func(uint64, int) ([]syncrelay.Entry, error), cursor uint64, seen, unseenLocal map[string]struct{}) error {
	wires, _, err := readReconnectPrefixList(ctx, list, cursor)
	if err != nil {
		return err
	}
	for index, wire := range wires {
		key := string(wire)
		if _, known := seen[key]; !known {
			return fmt.Errorf("%w: unexpected envelope at position %d", ErrReconnectRelayLog, index+1)
		}
		delete(unseenLocal, key)
	}
	return nil
}

func readReconnectRelayPage(ctx context.Context, list func(uint64, int) ([]syncrelay.Entry, error), after, through uint64) ([]syncrelay.Entry, error) {
	if list == nil || after >= through || through > replicastore.MaxExchangeEnvelopes {
		return nil, ErrReconnectRelayLog
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limit := int(min(through-after, uint64(syncrelay.MaxPageSize)))
	page, err := list(after, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReconnectRelayLog, err)
	}
	if len(page) != limit {
		return nil, fmt.Errorf("%w: incomplete page after %d", ErrReconnectRelayLog, after)
	}
	for index, entry := range page {
		if entry.Cursor != after+uint64(index)+1 {
			return nil, fmt.Errorf("%w: unexpected position %d", ErrReconnectRelayLog, entry.Cursor)
		}
	}
	return page, nil
}
