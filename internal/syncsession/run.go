package syncsession

import (
	"bytes"
	"context"
	"errors"
	"sync"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncrelay"
)

var (
	// ErrSessionPaused means the session is holding its queue until resumed.
	ErrSessionPaused   = errors.New("exchange session is paused")
	ErrSessionInactive = errors.New("exchange requires opt-in and full unlock")
	ErrSessionChanged  = errors.New("exchange session changed during the request")
	ErrRunInProgress   = errors.New("exchange run already in progress")
)

// Relay is the transport used by an explicit exchange run.
type Relay interface {
	Push(context.Context, []byte) (uint64, error)
	Pull(context.Context, uint64, int) ([]syncrelay.Entry, uint64, error)
}

// Session gates explicit exchange on a test replica.
type Session struct {
	mu           sync.Mutex
	enabled      bool
	unlocked     bool
	paused       bool
	disconnected bool
	closed       bool
	inFlight     int
	generation   uint64
	cancel       context.CancelFunc
	store        ExchangeStore
	confirmed    replicastore.ExchangeContext
	relay        Relay
	removalID    [32]byte
	reconnectID  [16]byte
}

func cloneExchangeContext(c replicastore.ExchangeContext) replicastore.ExchangeContext {
	cloned := c
	cloned.Checkpoint = bytes.Clone(c.Checkpoint)
	cloned.EpochKey = bytes.Clone(c.EpochKey)
	return cloned
}

// NewSession starts a locked session with exchange disabled.
// It owns private copies of EpochKey and Checkpoint so callers can clear
// their workspace buffers concurrently without racing in-flight runs.
func NewSession(store ExchangeStore, confirmed replicastore.ExchangeContext, relay Relay) *Session {
	return &Session{store: store, confirmed: cloneExchangeContext(confirmed), relay: relay}
}

// Close cancels any active run, prevents future operations, and wipes the
// session's copied key material once no RunOnce or Disconnect call is in flight.
func (s *Session) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.enabled = false
	s.unlocked = false
	s.invalidateRun()
	if s.inFlight == 0 {
		s.wipeConfirmedLocked()
	}
}

func (s *Session) wipeConfirmedLocked() {
	clear(s.confirmed.EpochKey)
	clear(s.confirmed.Checkpoint)
	s.confirmed.EpochKey = nil
	s.confirmed.Checkpoint = nil
}

func (s *Session) releaseInFlight() {
	s.mu.Lock()
	s.inFlight--
	if s.closed && s.inFlight == 0 {
		s.wipeConfirmedLocked()
	}
	s.mu.Unlock()
}

// SetAccess records opt-in and full unlock, including any required second factor.
// A change cancels the current run before returning.
func (s *Session) SetAccess(enabled, fullyUnlocked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.disconnected || (s.enabled == enabled && s.unlocked == fullyUnlocked) {
		return
	}
	s.enabled, s.unlocked = enabled, fullyUnlocked
	s.invalidateRun()
}

// SetPaused holds or releases the in-memory pause. It never starts an exchange.
func (s *Session) SetPaused(paused bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.disconnected || s.paused == paused {
		return
	}
	s.paused = paused
	s.invalidateRun()
}

type exchangeDisconnector interface {
	DisconnectExchange(context.Context, replicastore.ExchangeBinding, int64) error
}

// Disconnect closes the session and records the disconnection in the replica.
// The session remains closed on error. Calling Disconnect again retries the write.
func (s *Session) Disconnect(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionChanged
	}
	if !s.disconnected {
		s.disconnected = true
		s.invalidateRun()
	}
	s.inFlight++
	s.mu.Unlock()
	defer s.releaseInFlight()

	store, ok := s.store.(exchangeDisconnector)
	if !ok {
		return errors.New("exchange store does not support disconnection")
	}
	view, err := s.store.ReadExchange(ctx, s.confirmed)
	if err != nil {
		return err
	}
	if view.State != nil && view.State.ReconnectID != s.reconnectID {
		return nil
	}
	return store.DisconnectExchange(ctx, s.confirmed.Binding, view.Generation)
}

// invalidateRun is called with s.mu held.
func (s *Session) invalidateRun() {
	s.generation++
	if s.cancel != nil {
		s.cancel()
	}
}

// RunOnce sends at most one queued envelope and reads one page. A full relay
// still permits the pull and leaves ErrQuotaExceeded in the returned error.
func (s *Session) RunOnce(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionInactive
	}
	if s.disconnected {
		s.mu.Unlock()
		return replicastore.ErrExchangeDisconnected
	}
	if s.paused {
		s.mu.Unlock()
		return ErrSessionPaused
	}
	if !s.enabled || !s.unlocked {
		s.mu.Unlock()
		return ErrSessionInactive
	}
	if s.cancel != nil {
		s.mu.Unlock()
		return ErrRunInProgress
	}
	ctx, cancel := context.WithCancel(ctx)
	generation := s.generation
	s.cancel = cancel
	s.inFlight++
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		s.cancel = nil
		s.inFlight--
		if s.closed && s.inFlight == 0 {
			s.wipeConfirmedLocked()
		}
		s.mu.Unlock()
	}()
	view, err := s.store.ReadExchange(ctx, s.confirmed)
	if err != nil {
		return err
	}
	if view.State == nil {
		return replicastore.ErrExchangeMode
	}
	if view.State.Disconnected || view.State.ReconnectID != s.reconnectID {
		return replicastore.ErrExchangeDisconnected
	}
	active := view.State.ActivatedRemoval
	if view.State.Removal != nil ||
		(active == nil && s.removalID != [32]byte{}) ||
		(active != nil && (s.removalID == [32]byte{} || active.ID != s.removalID)) {
		return ErrRemovalRelayPaused
	}
	var quotaErr error
	for _, entry := range view.State.Journal {
		if entry.Sequence <= view.State.SentSequence {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		cursor, err := s.relay.Push(ctx, entry.Wire)
		if errors.Is(err, syncrelay.ErrQuotaExceeded) {
			quotaErr = err
			break
		}
		if err != nil {
			return err
		}
		if cursor == 0 {
			return syncrelay.ErrInvalidRelayResponse
		}
		if err := s.commitResult(ctx, generation, func() error {
			return s.store.CommitExchange(ctx, s.confirmed, view.Generation, nil, entry.Sequence, view.State.Cursor)
		}); err != nil {
			return err
		}
		break
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(quotaErr, err)
	}
	after := view.State.Cursor
	page, next, err := s.relay.Pull(ctx, after, syncrelay.MaxPageSize)
	if err != nil {
		return errors.Join(quotaErr, err)
	}
	return errors.Join(quotaErr, s.commitResult(ctx, generation, func() error {
		return AcceptPage(ctx, s.store, s.confirmed, after, page, next)
	}))
}

func (s *Session) commitResult(ctx context.Context, generation uint64, write func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if generation != s.generation {
		return ErrSessionChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return write()
}
