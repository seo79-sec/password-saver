package syncsession

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"sync"
	"testing"
	"time"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncrelay"
)

type raceStore struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	seenKey []byte
}

func (r *raceStore) ReadExchange(_ context.Context, confirmed replicastore.ExchangeContext) (replicastore.ExchangeView, error) {
	r.once.Do(func() { close(r.entered) })
	<-r.release
	// Read every byte of EpochKey and Checkpoint while caller clears its own buffers
	// and calls Session.Close(). Under -race, aliasing triggers an immediate failure.
	r.seenKey = bytes.Clone(confirmed.EpochKey)
	_ = bytes.Clone(confirmed.Checkpoint)
	return replicastore.ExchangeView{}, context.Canceled
}

func (r *raceStore) CommitExchange(context.Context, replicastore.ExchangeContext, int64, []replicastore.ExchangeEnvelope, uint64, uint64) error {
	return nil
}

type noopRelay struct{}

func (noopRelay) Push(context.Context, []byte) (uint64, error) { return 1, nil }
func (noopRelay) Pull(context.Context, uint64, int) ([]syncrelay.Entry, uint64, error) {
	return nil, 0, nil
}

func TestSessionCloseDoesNotRaceOrBlockInFlightRun(t *testing.T) {
	epochKey := bytes.Repeat([]byte{0x5a}, 32)
	checkpoint := bytes.Repeat([]byte{0x7b}, 64)
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	confirmed := replicastore.ExchangeContext{
		EpochKey:   epochKey,
		Checkpoint: checkpoint,
		Signers:    map[[16]byte]ed25519.PublicKey{{1}: pub},
	}
	store := &raceStore{entered: make(chan struct{}), release: make(chan struct{})}
	session := NewSession(store, confirmed, noopRelay{})
	session.SetAccess(true, true)

	done := make(chan error, 1)
	go func() { done <- session.RunOnce(t.Context()) }()

	select {
	case <-store.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("RunOnce did not enter ReadExchange")
	}

	// Simulate Logout(): close session without waiting on blocked call and clear workspace buffers.
	closeDone := make(chan struct{})
	go func() {
		session.Close()
		clear(epochKey)
		clear(checkpoint)
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Session.Close blocked on in-flight RunOnce")
	}

	close(store.release)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("RunOnce did not return")
	}

	if !bytes.Equal(store.seenKey, bytes.Repeat([]byte{0x5a}, 32)) {
		t.Fatal("in-flight RunOnce observed cleared EpochKey")
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.confirmed.EpochKey != nil || session.confirmed.Checkpoint != nil {
		t.Fatal("Session.Close did not wipe copied key buffers after in-flight RunOnce returned")
	}
}
