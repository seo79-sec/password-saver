package replicastore

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"

	"password-saver/internal/syncmerge"
	"password-saver/internal/syncwire"
)

func TestResumeReconnectMergeTransaction(t *testing.T) {
	ctx := t.Context()
	store, path := newStore(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	signer := ed25519.NewKeyFromSeed(make([]byte, 32))
	b := ExchangeBinding{SpaceID: [16]byte{1}, DeviceID: [16]byte{2}, Epoch: 2, MembershipHash: sha256.Sum256([]byte("membership")), RelayURL: "https://relay.test"}
	key := make([]byte, 32)
	signers := map[[16]byte]ed25519.PublicKey{b.DeviceID: signer.Public().(ed25519.PublicKey), [16]byte{4}: signer.Public().(ed25519.PublicKey)}
	checkpoint, err := syncwire.NewReceiver(b.SpaceID, 1, key, signers).MarshalCheckpoint()
	check(err)
	b.CheckpointHash = sha256.Sum256(checkpoint)
	c := ExchangeContext{Binding: b, Checkpoint: checkpoint, EpochKey: key, Signers: signers}
	read := func() ExchangeView { t.Helper(); v, err := store.ReadExchange(ctx, c); check(err); return v }
	check(store.CommitExchange(ctx, c, read().Generation, nil, 0, 0))
	check(store.DisconnectExchange(ctx, b, read().Generation))
	wire, _, err := syncwire.SealOperation(syncwire.Header{Type: 1, Version: 1, SpaceID: b.SpaceID, DeviceID: [16]byte{4}, Epoch: b.Epoch, Seq: 1}, syncwire.LocalOperation{RecordID: [16]byte{3}, Action: syncmerge.Put}, key, signer)
	check(err)
	merged, err := syncwire.ReplayCheckpoint(checkpoint, [][]byte{wire}, b.SpaceID, b.Epoch, key, signers)
	check(err)
	defer clear(merged)
	receipt := ReconnectMergeReceipt{Generation: read().Generation, Cursor: 1, CheckpointHash: sha256.Sum256(merged), MergeHash: sha256.Sum256(merged), RelayHash: sha256.Sum256(wire)}
	check(store.ApplyReconnectMerge(ctx, c, receipt, 0, 0, [][]byte{wire}))
	before := read()
	hash, _ := ReconnectQueueHash(before.State)
	owner := ReconnectSendConfirmation{ReplicaID: store.Identity(), Binding: b, Generation: before.Generation, Cursor: 1, Receipt: receipt, QueueHash: hash}
	id := [16]byte{7}
	for _, field := range []string{"identity", "binding", "generation", "cursor", "receipt", "queue"} {
		t.Run(field, func(t *testing.T) {
			bad := owner
			switch field {
			case "identity":
				bad.ReplicaID[0] ^= 1
			case "binding":
				bad.Binding.Epoch++
			case "generation":
				bad.Generation--
			case "cursor":
				bad.Cursor++
			case "receipt":
				bad.Receipt.RelayHash[0] ^= 1
			case "queue":
				bad.QueueHash[0] ^= 1
			}
			if err := store.ResumeReconnectMerge(ctx, c, bad, id); err == nil || !reflect.DeepEqual(before, read()) {
				t.Fatalf("invalid %s changed state: %v", field, err)
			}
		})
	}
	injected := errors.New("commit interrupted")
	store.beforeCommit = func() error { return injected }
	if err := store.ResumeReconnectMerge(ctx, c, owner, id); !errors.Is(err, injected) || !reflect.DeepEqual(before, read()) {
		t.Fatalf("before commit: %v", err)
	}
	store.beforeCommit = nil
	store.afterCommit = func() error { return injected }
	if err := store.ResumeReconnectMerge(ctx, c, owner, id); !errors.Is(err, ErrCommitUnknown) {
		t.Fatalf("after commit: %v", err)
	}
	check(store.Close())
	store = reopen(t, path)
	after := read()
	if after.Generation != before.Generation+1 || after.State.Disconnected || after.State.ReconnectMergeReceipt != nil || after.State.ReconnectID != id || after.State.Cursor != before.State.Cursor || !reflect.DeepEqual(after.State.Journal, before.State.Journal) {
		t.Fatal("resume was not atomic and durable")
	}
	if err := store.ResumeReconnectMerge(ctx, c, owner, [16]byte{8}); !errors.Is(err, ErrGeneration) {
		t.Fatalf("reused consent: %v", err)
	}
	if err := store.DisconnectExchange(ctx, b, before.Generation); !errors.Is(err, ErrGeneration) {
		t.Fatalf("old disconnect: %v", err)
	}
}
