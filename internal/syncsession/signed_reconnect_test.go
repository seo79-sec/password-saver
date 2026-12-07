package syncsession

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncmerge"
	"password-saver/internal/syncpair"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncwire"
)

type signedReconnectFixture struct {
	stores      [2]*replicastore.Store
	paths       [2]string
	contexts    [2]replicastore.ExchangeContext
	membership  []byte
	fingerprint [32]byte
	signers     [2]ed25519.PrivateKey
	log         *syncrelay.Log
}

func newSignedReconnectFixture(t *testing.T, relayURL ...string) *signedReconnectFixture {
	t.Helper()
	f := &signedReconnectFixture{log: syncrelay.NewLog(128, 128*syncrelay.MaxEnvelopeSize)}
	origin := "https://relay.test"
	if len(relayURL) != 0 {
		origin = relayURL[0]
	}
	initial, fingerprint, owner, err := syncpair.NewSpace()
	signedReconnectCheck(t, err)
	t.Cleanup(owner.Close)
	request, _, peer, err := syncpair.NewRequest(fingerprint, time.Now())
	signedReconnectCheck(t, err)
	parsed, _, err := syncpair.ParseRequest(request, time.Now())
	signedReconnectCheck(t, err)
	p := parsed.Header
	f.membership, err = owner.AddMember(initial, fingerprint, syncpair.Member{DeviceID: p.DeviceID, SigningPub: p.SigningPub, ExchangePub: p.ExchangePub})
	signedReconnectCheck(t, err)
	f.fingerprint = fingerprint
	m, err := syncpair.VerifySignedMembership(f.membership, fingerprint)
	signedReconnectCheck(t, err)
	seed, exchange := peer.PrivateBytes()
	clear(exchange)
	f.signers = [2]ed25519.PrivateKey{owner.DeviceSigningKey(), ed25519.NewKeyFromSeed(seed)}
	clear(seed)
	epochKey := bytes.Repeat([]byte{7}, 32)
	checkpoint, err := syncwire.NewReceiver(m.Header.SpaceID, m.Header.Epoch-1, epochKey, nil).MarshalCheckpoint()
	signedReconnectCheck(t, err)
	signers := map[[16]byte]ed25519.PublicKey{}
	for _, member := range m.Header.Members {
		signers[member.DeviceID] = member.SigningPub[:]
	}
	for i, member := range m.Header.Members {
		c := replicastore.ExchangeContext{Binding: replicastore.ExchangeBinding{SpaceID: m.Header.SpaceID, DeviceID: member.DeviceID, Epoch: m.Header.Epoch,
			MembershipHash: sha256.Sum256(f.membership), CheckpointHash: sha256.Sum256(checkpoint), RelayURL: origin},
			Checkpoint: checkpoint, EpochKey: epochKey, Signers: signers}
		f.contexts[i] = c
		f.paths[i] = filepath.Join(t.TempDir(), "profile.sqlite")
		f.stores[i], err = replicastore.Create(t.Context(), f.paths[i], queueTestKey)
		signedReconnectCheck(t, err)
		signedReconnectCheck(t, f.stores[i].CommitExchange(t.Context(), c, readQueue(t, f.stores[i], c).Generation, nil, 0, 0))
	}
	t.Cleanup(func() {
		for i, store := range f.stores {
			_ = store.Close()
			clear(f.signers[i])
		}
		clear(epochKey)
		clear(checkpoint)
	})
	return f
}

func signedReconnectCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSignedReconnectFileAfterReopen(t *testing.T) {
	f := newSignedReconnectFixture(t)
	ctx := t.Context()
	owner, peer := f.contexts[0], f.contexts[1]
	// More than one page, with a concurrent edit/delete conflict retained in the
	// canonical history. The other device has not consumed the relay prefix.
	var parent [32]byte
	for i := range syncrelay.MaxPageSize + 1 {
		op := syncwire.LocalOperation{RecordID: [16]byte{10}, Action: syncmerge.Put, Data: []byte("checkpoint contents")}
		if i != 0 {
			op.Parents = [][32]byte{parent}
		}
		wire, err := QueueLocal(ctx, f.stores[0], owner, f.signers[0], string(rune('A'+i)), op)
		signedReconnectCheck(t, err)
		parent = sha256.Sum256(wire)
		_, err = f.log.Append(wire)
		signedReconnectCheck(t, err)
	}
	// A peer deletion races with the last owner's edit.
	wire, err := QueueLocal(ctx, f.stores[1], peer, f.signers[1], "peer deletion", syncwire.LocalOperation{RecordID: [16]byte{10}, Action: syncmerge.Delete})
	signedReconnectCheck(t, err)
	_, err = f.log.Append(wire)
	signedReconnectCheck(t, err)
	through := uint64(syncrelay.MaxPageSize + 2)
	for after := uint64(0); after < through; {
		page, err := f.log.List(after, syncrelay.MaxPageSize)
		signedReconnectCheck(t, err)
		next := page[len(page)-1].Cursor
		signedReconnectCheck(t, AcceptPage(ctx, f.stores[0], owner, after, page, next))
		after = next
	}
	signedReconnectCheck(t, f.stores[1].DisconnectExchange(ctx, peer.Binding, readQueue(t, f.stores[1], peer).Generation))
	beforeOwner := readQueue(t, f.stores[0], owner)
	beforePeer := readQueue(t, f.stores[1], peer)
	data, err := ExportReconnectCheckpoint(ctx, f.stores[0], owner, f.membership, f.fingerprint, f.signers[0], f.log.List, through)
	signedReconnectCheck(t, err)
	file := filepath.Join(t.TempDir(), "checkpoint.cbor")
	signedReconnectCheck(t, os.WriteFile(file, data, 0600))
	if bytes.Contains(data, []byte("checkpoint contents")) {
		t.Fatal("file exposes plaintext record")
	}
	for i, store := range f.stores {
		signedReconnectCheck(t, store.Close())
		f.stores[i], err = replicastore.Open(ctx, f.paths[i], queueTestKey)
		signedReconnectCheck(t, err)
	}
	beforeDB, err := os.ReadFile(f.paths[1])
	signedReconnectCheck(t, err)
	var previous ReconnectCheckpoint
	for range 2 {
		data, err = os.ReadFile(file)
		signedReconnectCheck(t, err)
		remote, cursor, err := ImportReconnectCheckpoint(ctx, f.stores[1], peer, f.membership, f.fingerprint, data)
		signedReconnectCheck(t, err)
		if cursor != through || remote.CheckpointHash != sha256.Sum256(remote.Wire) {
			t.Fatal("lost signed cursor or hash")
		}
		if previous.Wire != nil && !reflect.DeepEqual(remote, previous) {
			t.Fatal("verification is not reproducible for the same two files")
		}
		previous = remote
		inspection, err := InspectReconnect(ctx, f.stores[1], peer, remote)
		signedReconnectCheck(t, err)
		if inspection.Comparison != ReconnectMismatch {
			t.Fatal("file unexpectedly applied data")
		}
	}
	if !reflect.DeepEqual(beforeOwner, readQueue(t, f.stores[0], owner)) || !reflect.DeepEqual(beforePeer, readQueue(t, f.stores[1], peer)) {
		t.Fatal("file preparation mutated state")
	}
	for _, bad := range [][]byte{nil, {0xa0}, data[:len(data)-1], append(bytes.Clone(data), 0), make([]byte, syncpair.MaxReconnectCheckpointSize+1)} {
		remote, cursor, err := ImportReconnectCheckpoint(ctx, f.stores[1], peer, f.membership, f.fingerprint, bad)
		if err == nil || cursor != 0 || !reflect.DeepEqual(remote, ReconnectCheckpoint{}) {
			t.Fatal("parse failure returned a checkpoint")
		}
	}
	for _, i := range []int{0, 5, len(data) / 2, len(data) - 1} {
		bad := bytes.Clone(data)
		bad[i] ^= 1
		remote, cursor, err := ImportReconnectCheckpoint(ctx, f.stores[1], peer, f.membership, f.fingerprint, bad)
		if err == nil || cursor != 0 || !reflect.DeepEqual(remote, ReconnectCheckpoint{}) {
			t.Fatalf("accepted changed byte %d", i)
		}
	}
	afterDB, err := os.ReadFile(f.paths[1])
	signedReconnectCheck(t, err)
	if !bytes.Equal(beforeDB, afterDB) || !reflect.DeepEqual(beforePeer, readQueue(t, f.stores[1], peer)) {
		t.Fatal("failed verification changed SQLite")
	}
	// Applying requires the existing explicit reconnect workflow.
	signedReconnectCheck(t, ReconcileReconnect(ctx, f.stores[1], peer, previous, f.log, ReconnectReconciliation{Generation: beforePeer.Generation, CheckpointHash: previous.CheckpointHash, Cursor: through}))
	inspection, err := InspectReconnect(ctx, f.stores[1], peer, previous)
	signedReconnectCheck(t, err)
	if inspection.Comparison != ReconnectMatch || !readQueue(t, f.stores[1], peer).State.Disconnected {
		t.Fatal("existing reconnect flow did not reconcile while staying disconnected")
	}
	clear(previous.Wire)
}

func TestSignedReconnectExportRejectsAheadSnapshot(t *testing.T) {
	f := newSignedReconnectFixture(t)
	c := f.contexts[0]
	store := f.stores[0]
	ctx := t.Context()
	// Cursor zero exports an actual empty current-epoch checkpoint.
	data, err := ExportReconnectCheckpoint(ctx, store, c, f.membership, f.fingerprint, f.signers[0], f.log.List, 0)
	signedReconnectCheck(t, err)
	if len(data) == 0 {
		t.Fatal("empty export")
	}
	wire, err := QueueLocal(ctx, store, c, f.signers[0], "offline", syncwire.LocalOperation{RecordID: [16]byte{9}, Action: syncmerge.Put, Data: []byte("offline")})
	signedReconnectCheck(t, err)
	before := readQueue(t, store, c)
	if data, err := ExportReconnectCheckpoint(ctx, store, c, f.membership, f.fingerprint, f.signers[0], f.log.List, 0); !errors.Is(err, ErrReconnectExportAhead) || data != nil {
		t.Fatalf("exported ahead snapshot: %v", err)
	}
	// A send acknowledgement alone does not establish a consumed relay prefix.
	signedReconnectCheck(t, store.CommitExchange(ctx, c, before.Generation, nil, 1, 0))
	if data, err := ExportReconnectCheckpoint(ctx, store, c, f.membership, f.fingerprint, f.signers[0], f.log.List, 0); !errors.Is(err, ErrReconnectExportAhead) || data != nil {
		t.Fatalf("trusted sent sequence as a cursor: %v", err)
	}
	_, err = f.log.Append(wire)
	signedReconnectCheck(t, err)
	signedReconnectCheck(t, AcceptPage(ctx, store, c, 0, []syncrelay.Entry{{Cursor: 1, Wire: wire}}, 1))
	before = readQueue(t, store, c)
	for name, list := range map[string]func(uint64, int) ([]syncrelay.Entry, error){
		"truncated": func(uint64, int) ([]syncrelay.Entry, error) { return nil, nil },
		"gap":       func(uint64, int) ([]syncrelay.Entry, error) { return []syncrelay.Entry{{Cursor: 2, Wire: wire}}, nil },
		"bad signature": func(uint64, int) ([]syncrelay.Entry, error) {
			bad := bytes.Clone(wire)
			bad[len(bad)-1] ^= 1
			return []syncrelay.Entry{{Cursor: 1, Wire: bad}}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			if data, err := ExportReconnectCheckpoint(ctx, store, c, f.membership, f.fingerprint, f.signers[0], list, 1); err == nil || data != nil {
				t.Fatal("exported unverified prefix")
			}
		})
	}
	if !reflect.DeepEqual(before, readQueue(t, store, c)) {
		t.Fatal("failed export mutated SQLite")
	}
	_, err = ExportReconnectCheckpoint(ctx, store, c, f.membership, f.fingerprint, f.signers[0], f.log.List, 1)
	signedReconnectCheck(t, err)
	if data, err := ExportReconnectCheckpoint(ctx, store, c, f.membership, f.fingerprint, f.signers[0], f.log.List, 0); err == nil || data != nil {
		t.Fatal("exported stale cursor")
	}
}
