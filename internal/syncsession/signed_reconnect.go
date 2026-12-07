package syncsession

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncpair"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncwire"
)

// ErrReconnectExportAhead requires normal exchange to finish before exporting.
var ErrReconnectExportAhead = errors.New("checkpoint differs from the verified relay prefix; complete normal exchange before exporting")

// ExportReconnectCheckpoint reads one connected generation and signs it only
// after replaying the complete relay prefix at through. list must address the
// relay already associated with confirmed.Binding. It never writes SQLite.
func ExportReconnectCheckpoint(ctx context.Context, store reconnectReader, confirmed replicastore.ExchangeContext, membership []byte, fingerprint [32]byte, signer ed25519.PrivateKey, list func(uint64, int) ([]syncrelay.Entry, error), through uint64) ([]byte, error) {
	confirmed, err := reconnectMembershipContext(confirmed, membership, fingerprint)
	if err != nil {
		return nil, err
	}
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return nil, err
	}
	state := view.State
	if state == nil || state.Disconnected {
		return nil, replicastore.ErrExchangeDisconnected
	}
	if state.Removal != nil {
		return nil, ErrRemovalRelayPaused
	}
	if list == nil || through != state.Cursor || through > syncpair.MaxReconnectCursor {
		return nil, ErrReconnectRelayLog
	}
	if len(view.Pending) != 0 {
		return nil, ErrReconnectExportAhead
	}
	var journal [][]byte
	size := 0
	for after := uint64(0); after < through; {
		page, err := readReconnectRelayPage(ctx, list, after, through)
		if err != nil {
			return nil, err
		}
		for _, entry := range page {
			if len(entry.Wire) == 0 || len(entry.Wire) > syncrelay.MaxEnvelopeSize {
				return nil, ErrInvalidPage
			}
			if len(entry.Wire) > replicastore.MaxExchangeWireBytes-size {
				return nil, replicastore.ErrLimit
			}
			size += len(entry.Wire)
			journal = append(journal, entry.Wire)
			after = entry.Cursor
		}
	}
	b := confirmed.Binding
	prefix, err := syncwire.ReplayCheckpoint(confirmed.Checkpoint, journal, b.SpaceID, b.Epoch, confirmed.EpochKey, confirmed.Signers)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReconnectRelayLog, err)
	}
	defer clear(prefix)
	local, err := replayRemovalCheckpoint(confirmed, state)
	if err != nil {
		return nil, err
	}
	defer clear(local)
	if !bytes.Equal(local, prefix) {
		return nil, ErrReconnectExportAhead
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return syncpair.SealReconnectCheckpoint(local, membership, fingerprint, b.DeviceID, through, confirmed.EpochKey, signer)
}

// ImportReconnectCheckpoint returns authenticated input for the existing
// reconnect workflow and its signed cursor. membership and fingerprint are read
// from the local profile, never from the imported file. No data is applied.
func ImportReconnectCheckpoint(ctx context.Context, store reconnectReader, confirmed replicastore.ExchangeContext, membership []byte, fingerprint [32]byte, wire []byte) (ReconnectCheckpoint, uint64, error) {
	confirmed, err := reconnectMembershipContext(confirmed, membership, fingerprint)
	if err != nil {
		return ReconnectCheckpoint{}, 0, err
	}
	view, err := store.ReadExchange(ctx, confirmed)
	if err != nil {
		return ReconnectCheckpoint{}, 0, err
	}
	if view.State == nil || !view.State.Disconnected {
		return ReconnectCheckpoint{}, 0, ErrReconnectRequiresDisconnect
	}
	if view.State.Removal != nil {
		return ReconnectCheckpoint{}, 0, ErrRemovalRelayPaused
	}
	h, checkpoint, err := syncpair.OpenReconnectCheckpoint(wire, membership, fingerprint, confirmed.EpochKey)
	if err != nil {
		return ReconnectCheckpoint{}, 0, fmt.Errorf("%w: %w", ErrReconnectCheckpoint, err)
	}
	remote := ReconnectCheckpoint{SpaceID: h.SpaceID, Epoch: h.Epoch, MembershipHash: h.MembershipHash, CheckpointHash: h.CheckpointHash, Wire: checkpoint}
	if _, err := restoreReconnectCheckpoint(view.State, confirmed, remote); err != nil {
		clear(checkpoint)
		return ReconnectCheckpoint{}, 0, err
	}
	if err := ctx.Err(); err != nil {
		clear(checkpoint)
		return ReconnectCheckpoint{}, 0, err
	}
	return remote, h.Cursor, nil
}

func reconnectMembershipContext(confirmed replicastore.ExchangeContext, membership []byte, fingerprint [32]byte) (replicastore.ExchangeContext, error) {
	b := confirmed.Binding
	if sha256.Sum256(membership) != b.MembershipHash {
		return replicastore.ExchangeContext{}, ErrReconnectCheckpoint
	}
	m, err := syncpair.VerifySignedMembership(membership, fingerprint)
	if err != nil {
		return replicastore.ExchangeContext{}, err
	}
	if m.Header.SpaceID != b.SpaceID || m.Header.Epoch != b.Epoch {
		return replicastore.ExchangeContext{}, ErrReconnectCheckpoint
	}
	confirmed.Signers = make(map[[16]byte]ed25519.PublicKey, len(m.Header.Members))
	for _, member := range m.Header.Members {
		confirmed.Signers[member.DeviceID] = member.SigningPub[:]
	}
	if confirmed.Signers[b.DeviceID] == nil {
		return replicastore.ExchangeContext{}, ErrReconnectCheckpoint
	}
	return confirmed, nil
}
