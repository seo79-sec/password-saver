package replicastore

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"

	"password-saver/internal/syncmerge"
	"password-saver/internal/syncwire"
)

func TestStoreRebindRelayPreservesQueueAndSentSequence(t *testing.T) {
	ctx := context.Background()
	var key [KeySize]byte
	_, _ = rand.Read(key[:])
	store, err := Create(ctx, filepath.Join(t.TempDir(), "exchange.sqlite"), key)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var spaceID, deviceID [16]byte
	spaceID[0] = 1
	deviceID[0] = 2
	var epochKey [32]byte
	_, _ = rand.Read(epochKey[:])
	signers := map[[16]byte]ed25519.PublicKey{deviceID: pub}
	cp, err := syncwire.NewReceiver(spaceID, 1, epochKey[:], signers).MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}

	binding1 := ExchangeBinding{
		SpaceID:        spaceID,
		DeviceID:       deviceID,
		Epoch:          2,
		MembershipHash: sha256.Sum256([]byte("membership")),
		CheckpointHash: sha256.Sum256(cp),
		RelayURL:       "https://private.example.test:8443",
	}
	exCtx := ExchangeContext{
		Binding:    binding1,
		Checkpoint: cp,
		EpochKey:   epochKey[:],
		Signers:    signers,
	}
	initView, err := store.ReadExchange(ctx, exCtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CommitExchange(ctx, exCtx, initView.Generation, nil, 0, 0); err != nil {
		t.Fatal(err)
	}

	// Queue two local ops: mark #1 sent, leave #2 unsent.
	env1, dig1, err := syncwire.SealOperation(syncwire.Header{
		Type: 1, Version: 1, SpaceID: spaceID, Epoch: 2, DeviceID: deviceID, Seq: 1,
	}, syncwire.LocalOperation{RecordID: [16]byte{1}, Action: syncmerge.Put, Data: []byte(`{"id":"1"}`)}, epochKey[:], priv)
	if err != nil {
		t.Fatal(err)
	}
	env2, _, err := syncwire.SealOperation(syncwire.Header{
		Type: 1, Version: 1, SpaceID: spaceID, Epoch: 2, DeviceID: deviceID, Seq: 2, PrevHash: dig1,
	}, syncwire.LocalOperation{RecordID: [16]byte{2}, Action: syncmerge.Put, Data: []byte(`{"id":"2"}`)}, epochKey[:], priv)
	if err != nil {
		t.Fatal(err)
	}
	v, err := store.ReadExchange(ctx, exCtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CommitExchange(ctx, exCtx, v.Generation, []ExchangeEnvelope{
		{Wire: env1, CommandID: "cmd-1", CommandHash: sha256.Sum256(env1), Sequence: 1},
		{Wire: env2, CommandID: "cmd-2", CommandHash: sha256.Sum256(env2), Sequence: 2},
	}, 1, 5); err != nil {
		t.Fatal(err)
	}

	// Reject rebinding that mutates Epoch or SpaceID.
	v, err = store.ReadExchange(ctx, exCtx)
	if err != nil {
		t.Fatal(err)
	}
	badBinding := binding1
	badBinding.Epoch = 3
	badBinding.RelayURL = "https://managed.example.test"
	if err := store.RebindRelay(ctx, binding1, badBinding, v.Generation, 0); !errors.Is(err, ErrExchange) {
		t.Fatalf("expected ErrExchange for epoch change, got %v", err)
	}

	// Reject stale generation.
	binding2 := binding1
	binding2.RelayURL = "https://managed.example.test"
	if err := store.RebindRelay(ctx, binding1, binding2, v.Generation-1, 0); !errors.Is(err, ErrGeneration) {
		t.Fatalf("expected ErrGeneration for stale generation, got %v", err)
	}

	// Rebind cleanly to Relay 2.
	if err := store.RebindRelay(ctx, binding1, binding2, v.Generation, 0); err != nil {
		t.Fatalf("RebindRelay: %v", err)
	}
	exCtx2 := exCtx
	exCtx2.Binding = binding2
	v2, err := store.ReadExchange(ctx, exCtx2)
	if err != nil {
		t.Fatalf("ReadExchange after rebind: %v", err)
	}
	if v2.State.Binding.RelayURL != binding2.RelayURL || v2.State.Cursor != 0 {
		t.Fatalf("unexpected rebind state: %+v", v2.State)
	}
	if v2.State.SentSequence != 1 || len(v2.State.Journal) != 2 || len(v2.Snapshot) != 2 {
		t.Fatalf("queue/sent/snapshot not preserved: sent=%d journal=%d snap=%d", v2.State.SentSequence, len(v2.State.Journal), len(v2.Snapshot))
	}
}
