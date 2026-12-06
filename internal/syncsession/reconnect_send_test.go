package syncsession

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncwire"
)

type sendFaultStore struct {
	*replicastore.Store
	fault             error
	commit, competing bool
	mutate            func(*replicastore.ExchangeView)
}

func (s sendFaultStore) ReadExchange(ctx context.Context, c replicastore.ExchangeContext) (replicastore.ExchangeView, error) {
	v, err := s.Store.ReadExchange(ctx, c)
	if err == nil && s.mutate != nil {
		s.mutate(&v)
	}
	return v, err
}
func (s sendFaultStore) ResumeReconnectMerge(ctx context.Context, c replicastore.ExchangeContext, owner replicastore.ReconnectSendConfirmation, id [16]byte) error {
	if s.commit {
		if s.competing {
			id[0] ^= 1
		}
		if err := s.Store.ResumeReconnectMerge(ctx, c, owner, id); err != nil {
			return err
		}
	}
	return s.fault
}

func TestReviewedMergeSession(t *testing.T) {
	for _, competing := range []bool{false, true} {
		t.Run(map[bool]string{false: "own commit", true: "competing commit"}[competing], func(t *testing.T) {
			ctx := t.Context()
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			_, _, c, signer := queueFixture(t)
			path := filepath.Join(t.TempDir(), "resume.sqlite")
			store, err := replicastore.Create(ctx, path, queueTestKey)
			check(err)
			t.Cleanup(func() { _ = store.Close() })
			read := func() replicastore.ExchangeView { return readQueue(t, store, c) }
			check(store.CommitExchange(ctx, c, read().Generation, nil, 0, 0))
			first := queueForRun(t, store, c, signer, "first")
			second := queueForRun(t, store, c, signer, "second")
			old := NewSession(store, c, nil)
			stale := NewSession(store, c, nil)
			check(old.Disconnect(ctx))
			header, peer := incomingWriter(c, 3)
			incoming, incomingHash := sealIncoming(t, header, c.EpochKey, peer, []byte("peer"))
			header.Seq++
			header.PrevHash = incomingHash
			incoming2, hash2 := sealIncoming(t, header, c.EpochKey, peer, []byte("peer second"))
			header.Seq++
			header.PrevHash = hash2
			waiting, _ := sealIncoming(t, header, c.EpochKey, peer, []byte("waiting"), [32]byte{99})
			log := syncrelay.NewLog(8, 8*syncrelay.MaxEnvelopeSize)
			_, err = log.Append(incoming)
			check(err)
			b := c.Binding
			_, err = log.Append(incoming2)
			check(err)
			checkpoint, err := syncwire.ReplayCheckpoint(c.Checkpoint, [][]byte{incoming, incoming2}, b.SpaceID, b.Epoch, c.EpochKey, c.Signers)
			check(err)
			defer clear(checkpoint)
			remote := ReconnectCheckpoint{SpaceID: b.SpaceID, Epoch: b.Epoch, MembershipHash: b.MembershipHash, CheckpointHash: sha256.Sum256(checkpoint), Wire: checkpoint}
			merge, err := PreviewReconnectMerge(ctx, store, c, remote, log, 2)
			check(err)
			check(ApplyReconnectMerge(ctx, store, c, remote, log, merge.Confirmation()))
			check(store.Close())
			store, err = replicastore.Open(ctx, path, queueTestKey)
			check(err)
			old.store, stale.store = store, store
			preview, err := PrepareReconnectSend(ctx, store, c, log)
			check(err)
			if preview.Operations != 2 {
				t.Fatalf("queue count = %d", preview.Operations)
			}
			owner := preview.Confirmation()
			before := read()
			pushes, pulls, factories := 0, 0, 0
			var sent [][]byte
			var cursors []uint64
			factory := func(got *syncrelay.Log) (Relay, error) {
				factories++
				if got != log {
					t.Fatal("wrong log")
				}
				return runRelay{push: func(_ context.Context, wire []byte) (uint64, error) {
					pushes++
					sent = append(sent, bytes.Clone(wire))
					return log.Append(wire)
				},
					pull: func(_ context.Context, after uint64, limit int) ([]syncrelay.Entry, uint64, error) {
						pulls++
						cursors = append(cursors, after)
						page, err := log.List(after, limit)
						return page, after + uint64(len(page)), err
					}}, nil
			}
			other, _, _, _ := queueFixture(t)
			badQueue, badReceipt := owner, owner
			badQueue.saved.QueueHash[0] ^= 1
			badReceipt.saved.Receipt.MergeHash[0] ^= 1
			outdated := owner
			outdated.saved.Generation--
			for _, test := range []struct {
				name  string
				store reconnectSendStore
				owner ReconnectSendConfirmation
				log   *syncrelay.Log
				want  error
			}{
				{"foreign", other, owner, log, replicastore.ErrReconnectConfirmation},
				{"generation", store, outdated, log, replicastore.ErrGeneration},
				{"queue", store, badQueue, log, replicastore.ErrReconnectConfirmation},
				{"receipt", store, badReceipt, log, replicastore.ErrReconnectConfirmation},
				{"truncated", store, owner, syncrelay.NewLog(8, 8*syncrelay.MaxEnvelopeSize), ErrReconnectRelayLog},
				{"removal", sendFaultStore{Store: store, mutate: func(v *replicastore.ExchangeView) { v.State.Removal = &replicastore.RemovalCandidate{} }}, owner, log, replicastore.ErrRemovalStaged},
				{"changed journal", sendFaultStore{Store: store, mutate: func(v *replicastore.ExchangeView) { v.State.SentSequence++ }}, owner, log, replicastore.ErrReconnectConfirmation},
				{"pending dependency", sendFaultStore{Store: store, mutate: func(v *replicastore.ExchangeView) {
					v.State.Journal = append(v.State.Journal, replicastore.ExchangeEnvelope{Wire: waiting})
				}}, owner, log, syncwire.ErrReplayPending},
				{"merge hash", sendFaultStore{Store: store, mutate: func(v *replicastore.ExchangeView) { v.State.ReconnectMergeReceipt.MergeHash[0] ^= 1 }}, owner, log, replicastore.ErrReconnectConfirmation},
			} {
				t.Run(test.name, func(t *testing.T) {
					s, err := NewReviewedMergeSession(ctx, test.store, c, test.log, test.owner, factory)
					if s != nil || !errors.Is(err, test.want) {
						t.Fatalf("session %v err %v want %v", s, err, test.want)
					}
				})
			}
			substituted := syncrelay.NewLog(8, 8*syncrelay.MaxEnvelopeSize)
			_, err = substituted.Append(first)
			check(err)
			_, err = substituted.Append(second)
			check(err)
			if _, err := PrepareReconnectSend(ctx, store, c, substituted); !errors.Is(err, replicastore.ErrReconnectConfirmation) {
				t.Fatalf("substitution: %v", err)
			}
			reordered := syncrelay.NewLog(8, 8*syncrelay.MaxEnvelopeSize)
			_, err = reordered.Append(incoming2)
			check(err)
			_, err = reordered.Append(incoming)
			check(err)
			if _, err := PrepareReconnectSend(ctx, store, c, reordered); !errors.Is(err, replicastore.ErrReconnectConfirmation) {
				t.Fatalf("reordered prefix: %v", err)
			}
			if factories != 0 {
				t.Fatal("invalid consent reached factory")
			}
			injected := errors.New("factory or precommit failure")
			if s, err := NewReviewedMergeSession(ctx, store, c, log, owner, func(*syncrelay.Log) (Relay, error) { return nil, injected }); s != nil || !errors.Is(err, injected) {
				t.Fatalf("factory: %v", err)
			}
			for _, fault := range []error{injected, replicastore.ErrCommitUnknown} {
				if s, err := NewReviewedMergeSession(ctx, sendFaultStore{Store: store, fault: fault}, c, log, owner, factory); s != nil || !errors.Is(err, fault) {
					t.Fatalf("uncommitted: %v", err)
				}
			}
			if !reflect.DeepEqual(before, read()) || pushes != 0 || pulls != 0 {
				t.Fatal("failed attempt changed state or sent requests")
			}
			session, err := NewReviewedMergeSession(ctx, sendFaultStore{Store: store, commit: true, competing: competing, fault: replicastore.ErrCommitUnknown}, c, log, owner, factory)
			if competing {
				if session != nil || !errors.Is(err, replicastore.ErrCommitUnknown) {
					t.Fatalf("claimed competing commit: %v", err)
				}
				return
			}
			check(err)
			if read().State.ReconnectMergeReceipt != nil {
				t.Fatal("receipt was not consumed")
			}
			check(old.Disconnect(ctx))
			stale.SetAccess(true, true)
			if err := stale.RunOnce(ctx); !errors.Is(err, replicastore.ErrExchangeDisconnected) {
				t.Fatalf("stale run: %v", err)
			}
			calls := factories
			if s, err := NewReviewedMergeSession(ctx, store, c, log, owner, factory); s != nil || err == nil || calls != factories {
				t.Fatal("reused confirmation")
			}
			for _, access := range [][2]bool{{false, false}, {true, false}, {false, true}} {
				session.SetAccess(access[0], access[1])
				if err := session.RunOnce(ctx); !errors.Is(err, ErrSessionInactive) {
					t.Fatal(err)
				}
			}
			session.SetAccess(true, true)
			if pushes != 0 || pulls != 0 {
				t.Fatal("requests before explicit authorized run")
			}
			check(session.RunOnce(ctx))
			check(session.RunOnce(ctx))
			if !reflect.DeepEqual(sent, [][]byte{first, second}) || pushes != 2 || pulls != 2 || cursors[0] != 2 {
				t.Fatalf("wrong bytes/order/cursor: pushes=%d pulls=%d cursors=%v", pushes, pulls, cursors)
			}
			if read().State.SentSequence != 2 || read().State.Cursor != 4 {
				t.Fatal("progress lost")
			}
		})
	}
}

// Exercise receipt verification against a real activated-removal journal without
// changing the parent fixture. Only the pinned signer may be used for replay.
func testReviewedMergeActivatedReceipt(t *testing.T, store *replicastore.Store, confirmed replicastore.ExchangeContext) {
	t.Helper()
	ctx := t.Context()
	view := readQueue(t, store, confirmed)
	if view.State.ActivatedRemoval == nil {
		t.Fatal("fixture must have activated removal")
	}
	checkpoint, err := replayRemovalCheckpoint(reconnectReplayContext(confirmed, view.State), view.State)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(checkpoint)
	log := syncrelay.NewLog(8, 8*syncrelay.MaxEnvelopeSize)
	hash := sha256.New()
	for _, entry := range view.State.Journal {
		if _, err := log.Append(entry.Wire); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(entry.Wire)
		hash.Write(digest[:])
	}
	var relayHash [32]byte
	copy(relayHash[:], hash.Sum(nil))
	view.State.Disconnected = true
	view.State.Cursor = uint64(len(view.State.Journal))
	view.State.ReconnectMergeReceipt = &replicastore.ReconnectMergeReceipt{
		Generation: view.Generation - 1, Cursor: view.State.Cursor, CheckpointHash: sha256.Sum256(checkpoint), MergeHash: sha256.Sum256(checkpoint), RelayHash: relayHash,
	}
	// An activated transition pins its signer independently of caller-supplied signers.
	confirmed.Signers = nil
	preview, err := prepareReconnectSendView(ctx, store.Identity(), view, confirmed, log)
	if err != nil || preview.Operations != 1 {
		t.Fatalf("activated epoch receipt: %+v %v", preview, err)
	}
	wrongKey := confirmed
	wrongKey.EpochKey = bytes.Clone(confirmed.EpochKey)
	wrongKey.EpochKey[0] ^= 1
	defer clear(wrongKey.EpochKey)
	if _, err := prepareReconnectSendView(ctx, store.Identity(), view, wrongKey, log); !errors.Is(err, replicastore.ErrExchange) {
		t.Fatalf("unconfirmed epoch key: %v", err)
	}
	wrongEpoch := confirmed
	wrongEpoch.Binding.Epoch--
	if _, err := prepareReconnectSendView(ctx, store.Identity(), view, wrongEpoch, log); !errors.Is(err, replicastore.ErrExchange) {
		t.Fatalf("unconfirmed epoch: %v", err)
	}
}
