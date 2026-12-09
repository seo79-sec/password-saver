package replicastore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"unicode/utf8"

	"password-saver/internal/syncwire"
)

const (
	// MaxExchangeEnvelopes bounds the number of envelopes in a replica journal.
	MaxExchangeEnvelopes = 4096
	// MaxExchangeWireBytes bounds the total size of envelopes in a replica journal.
	MaxExchangeWireBytes = 4 << 20
)

var (
	// ErrExchangeDisconnected means the binding is retained for local reads only.
	ErrExchangeDisconnected = errors.New("replica exchange is disconnected")
	// ErrReconnectConfirmation indicates a conflicting or invalid reconnect confirmation.
	ErrReconnectConfirmation = errors.New("invalid replica reconnect confirmation")
	ErrExchangeMode          = errors.New("replica requires the exchange transaction or is not empty")
	ErrGeneration            = errors.New("replica generation changed")
	ErrExchange              = errors.New("invalid replica exchange state or binding")
)

type ExchangeBinding struct {
	SpaceID, DeviceID              [16]byte
	Epoch                          uint64
	MembershipHash, CheckpointHash [32]byte
	RelayURL                       string
}

// ExchangeEnvelope carries command metadata only for local changes.
type ExchangeEnvelope struct {
	Wire        []byte
	CommandID   string
	CommandHash [32]byte
	Sequence    uint64
}

// ReconnectConfirmation binds the owner's decision to a reviewed generation and checkpoint.
type ReconnectConfirmation struct {
	Generation     int64
	CheckpointHash [32]byte
	// RelayHash optionally pins the ordered prefix for reviewed HTTPS reconnect.
	// Zero retains compatibility with the earlier local-only confirmation path.
	RelayHash [32]byte `json:",omitzero"`
}

type ExchangeState struct {
	Binding               ExchangeBinding
	Journal               []ExchangeEnvelope
	SentSequence, Cursor  uint64
	Removal               *RemovalCandidate      `json:",omitempty"`
	ActivatedRemoval      *ActivatedRemoval      `json:",omitempty"`
	Disconnected          bool                   `json:",omitempty"`
	ReconnectConfirmation *ReconnectConfirmation `json:",omitempty"`
	ReconnectMergeReceipt *ReconnectMergeReceipt `json:",omitempty"`
	ReconnectID           [16]byte               `json:",omitzero"`
}

// ExchangeContext supplies the confirmed binding, checkpoint and keys for replay.
type ExchangeContext struct {
	Binding    ExchangeBinding
	Checkpoint []byte
	EpochKey   []byte
	Signers    map[[16]byte]ed25519.PublicKey
	// ValidateData is a trusted application schema check, never persisted.
	// It runs before a journal/cursor transaction can commit, including waiting operations.
	ValidateData func(recordID string, data []byte) error `json:"-"`
}

type ExchangeView struct {
	Generation int64
	State      *ExchangeState
	syncwire.ReplayResult
}

type exchangeCache struct {
	generation   int64
	envelopeHash [32]byte
	contextHash  [32]byte
	exchange     *ExchangeState
	replayState  *syncwire.ReplayState
	sequence     uint64
	wireBytes    int
	commands     map[string]bool
}

func (c *exchangeCache) close() {
	if c == nil {
		return
	}
	if c.replayState != nil {
		c.replayState.Close()
		c.replayState = nil
	}
	c.exchange = nil
	clear(c.commands)
	c.commands = nil
}

func exchangeContextDigest(c ExchangeContext) [32]byte {
	h := sha256.New()
	b := c.Binding
	h.Write([]byte("PasswordSaver/replicastore/exchange-context/v1\x00"))
	h.Write(b.SpaceID[:])
	h.Write(b.DeviceID[:])
	h.Write(binary.BigEndian.AppendUint64(nil, b.Epoch))
	h.Write(b.MembershipHash[:])
	h.Write(b.CheckpointHash[:])
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b.RelayURL))))
	h.Write([]byte(b.RelayURL))
	cpHash := sha256.Sum256(c.Checkpoint)
	h.Write(cpHash[:])
	keyHash := sha256.Sum256(c.EpochKey)
	h.Write(keyHash[:])
	ids := make([][16]byte, 0, len(c.Signers))
	for id := range c.Signers {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(ids))))
	for _, id := range ids {
		pub := c.Signers[id]
		h.Write(id[:])
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(pub))))
		h.Write(pub)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func cloneExchangeState(e *ExchangeState) *ExchangeState {
	if e == nil {
		return nil
	}
	cloned := *e
	if e.Journal != nil {
		cloned.Journal = make([]ExchangeEnvelope, len(e.Journal))
		for i, entry := range e.Journal {
			entry.Wire = bytes.Clone(entry.Wire)
			cloned.Journal[i] = entry
		}
	}
	if e.Removal != nil {
		r := *e.Removal
		r.Membership = bytes.Clone(r.Membership)
		r.Checkpoint = bytes.Clone(r.Checkpoint)
		r.KeyPackage = bytes.Clone(r.KeyPackage)
		cloned.Removal = &r
	}
	if e.ActivatedRemoval != nil {
		a := *e.ActivatedRemoval
		a.PreviousMembership = bytes.Clone(a.PreviousMembership)
		a.Transition.Membership = bytes.Clone(a.Transition.Membership)
		a.Transition.Checkpoint = bytes.Clone(a.Transition.Checkpoint)
		a.Transition.KeyPackage = bytes.Clone(a.Transition.KeyPackage)
		cloned.ActivatedRemoval = &a
	}
	if e.ReconnectConfirmation != nil {
		rc := *e.ReconnectConfirmation
		cloned.ReconnectConfirmation = &rc
	}
	if e.ReconnectMergeReceipt != nil {
		rm := *e.ReconnectMergeReceipt
		cloned.ReconnectMergeReceipt = &rm
	}
	return &cloned
}

func (e *ExchangeState) validateDetailed() (uint64, int, map[string]bool, error) {
	b := e.Binding
	if b.SpaceID == [16]byte{} || b.DeviceID == [16]byte{} || b.Epoch < 2 || b.RelayURL == "" ||
		b.MembershipHash == [32]byte{} || b.CheckpointHash == [32]byte{} {
		return 0, 0, nil, ErrExchange
	}
	if saved := e.ReconnectConfirmation; saved != nil &&
		(!e.Disconnected || saved.Generation < 1 || saved.CheckpointHash == [32]byte{}) {
		return 0, 0, nil, ErrReconnectConfirmation
	}
	if len(e.Journal) > MaxExchangeEnvelopes {
		return 0, 0, nil, ErrLimit
	}
	if e.Removal != nil {
		if err := e.Removal.validate(); err != nil {
			return 0, 0, nil, err
		}
	}
	if e.ActivatedRemoval != nil {
		active := e.ActivatedRemoval
		if err := active.Transition.validate(); err != nil {
			return 0, 0, nil, err
		}
		if e.Removal != nil || active.ID != sha256.Sum256(active.Transition.Checkpoint) ||
			b.MembershipHash != sha256.Sum256(active.Transition.Membership) || active.SigningPub == [32]byte{} ||
			active.Previous.MembershipHash != sha256.Sum256(active.PreviousMembership) {
			return 0, 0, nil, ErrExchange
		}
	}
	commands := make(map[string]bool)
	sequence, size, err := validateJournalEntries(b.DeviceID, e.Journal, 0, 0, commands)
	if err != nil {
		return 0, 0, nil, err
	}
	if e.SentSequence > sequence {
		return 0, 0, nil, ErrExchange
	}
	return sequence, size, commands, nil
}

func validateJournalEntries(deviceID [16]byte, entries []ExchangeEnvelope, sequence uint64, size int, commands map[string]bool) (uint64, int, error) {
	for _, entry := range entries {
		if len(entry.Wire) > MaxExchangeWireBytes-size {
			return 0, 0, ErrLimit
		}
		size += len(entry.Wire)
		if entry.CommandID == "" {
			if entry.Sequence != 0 || entry.CommandHash != [32]byte{} {
				return 0, 0, ErrExchange
			}
			continue
		}
		sequence++
		wire, err := syncwire.Parse(entry.Wire)
		if err != nil || wire.Header.DeviceID != deviceID || wire.Header.Seq != sequence || entry.Sequence != sequence ||
			entry.CommandHash == [32]byte{} || commands[entry.CommandID] || len(entry.CommandID) > maxIDBytes || !utf8.ValidString(entry.CommandID) {
			return 0, 0, ErrExchange
		}
		commands[entry.CommandID] = true
	}
	return sequence, size, nil
}

func (e *ExchangeState) validate() (uint64, error) {
	seq, _, _, err := e.validateDetailed()
	return seq, err
}

func (e *ExchangeState) buildReplayState(confirmed ExchangeContext) (*syncwire.ReplayState, uint64, int, map[string]bool, error) {
	b := e.Binding
	if e.ActivatedRemoval != nil {
		if e.ActivatedRemoval.EpochKeyHash != sha256.Sum256(confirmed.EpochKey) {
			return nil, 0, 0, nil, ErrExchange
		}
		confirmed.Signers = map[[16]byte]ed25519.PublicKey{b.DeviceID: e.ActivatedRemoval.SigningPub[:]}
	}
	if b != confirmed.Binding || b.CheckpointHash != sha256.Sum256(confirmed.Checkpoint) ||
		len(confirmed.EpochKey) != 32 || len(confirmed.Signers[b.DeviceID]) != ed25519.PublicKeySize {
		return nil, 0, 0, nil, ErrExchange
	}
	sequence, size, commands, err := e.validateDetailed()
	if err != nil {
		return nil, 0, 0, nil, err
	}
	rs, err := syncwire.NewReplayState(confirmed.Checkpoint, b.SpaceID, b.Epoch, confirmed.EpochKey, confirmed.Signers)
	if err != nil {
		return nil, 0, 0, nil, err
	}
	for _, entry := range e.Journal {
		if err := rs.Append(entry.Wire); err != nil {
			rs.Close()
			return nil, 0, 0, nil, err
		}
	}
	if confirmed.ValidateData != nil {
		if err := rs.ValidateAll(confirmed.ValidateData); err != nil {
			rs.Close()
			return nil, 0, 0, nil, err
		}
	}
	if rs.WriterSeq(b.DeviceID) != sequence {
		rs.Close()
		return nil, 0, 0, nil, ErrExchange
	}
	return rs, sequence, size, commands, nil
}

func (e *ExchangeState) replay(confirmed ExchangeContext) (syncwire.ReplayResult, error) {
	rs, _, _, _, err := e.buildReplayState(confirmed)
	if err != nil {
		return syncwire.ReplayResult{}, err
	}
	defer rs.Close()
	return rs.Result(), nil
}

// ReadExchange returns the generation and rebuilds the snapshot of an enabled replica.
func (s *Store) ReadExchange(ctx context.Context, confirmed ExchangeContext) (ExchangeView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ExchangeView{}, ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ExchangeView{}, storageError(err)
	}
	defer tx.Rollback()
	identity, generation, rawEnvelope, err := s.loadRaw(ctx, tx)
	if err != nil {
		return ExchangeView{}, storageError(err)
	}
	if identity != s.identity {
		return ExchangeView{}, ErrAuthentication
	}
	envHash := sha256.Sum256(rawEnvelope)
	ctxHash := exchangeContextDigest(confirmed)
	if s.cache != nil && s.cache.generation == generation && s.cache.envelopeHash == envHash && s.cache.contextHash == ctxHash {
		if confirmed.ValidateData != nil {
			if err := s.cache.replayState.ValidateAll(confirmed.ValidateData); err != nil {
				return ExchangeView{}, err
			}
		}
		return ExchangeView{
			Generation:   generation,
			State:        cloneExchangeState(s.cache.exchange),
			ReplayResult: s.cache.replayState.Result(),
		}, nil
	}
	plaintext, err := openState(&s.key, identity, generation, rawEnvelope)
	if err != nil {
		return ExchangeView{}, storageError(err)
	}
	defer clear(plaintext)
	data, _, err := decodeState(plaintext)
	if err != nil {
		return ExchangeView{}, storageError(err)
	}
	if data.Exchange == nil {
		return ExchangeView{Generation: generation}, nil
	}
	rs, seq, wireBytes, commands, err := data.Exchange.buildReplayState(confirmed)
	if err != nil {
		return ExchangeView{}, err
	}
	view := ExchangeView{
		Generation:   generation,
		State:        cloneExchangeState(data.Exchange),
		ReplayResult: rs.Result(),
	}
	s.invalidateCacheLocked()
	s.cache = &exchangeCache{
		generation:   generation,
		envelopeHash: envHash,
		contextHash:  ctxHash,
		exchange:     data.Exchange,
		replayState:  rs,
		sequence:     seq,
		wireBytes:    wireBytes,
		commands:     commands,
	}
	return view, nil
}

// CommitExchange enables exchange on an empty replica or appends to its journal
// and advances its progress. The caller passes the generation read previously.
func (s *Store) CommitExchange(ctx context.Context, confirmed ExchangeContext, expected int64, entries []ExchangeEnvelope, sent, cursor uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storageError(err)
	}
	defer tx.Rollback()
	identity, generation, rawEnvelope, err := s.loadRaw(ctx, tx)
	if err != nil {
		return storageError(err)
	}
	if identity != s.identity {
		return ErrAuthentication
	}
	envHash := sha256.Sum256(rawEnvelope)
	ctxHash := exchangeContextDigest(confirmed)

	// Fast path: incrementally verify only the newly appended entries when our
	// tamper-checked cache matches the exact committed SQLite row and context.
	if s.cache != nil && s.cache.generation == generation && s.cache.envelopeHash == envHash && s.cache.contextHash == ctxHash {
		cached := s.cache
		if cached.exchange.Disconnected {
			return ErrExchangeDisconnected
		}
		if cached.exchange.Removal != nil {
			return ErrRemovalStaged
		}
		if generation != expected {
			return ErrGeneration
		}
		if generation == math.MaxInt64 || len(entries) > MaxExchangeEnvelopes || len(cached.exchange.Journal)+len(entries) > MaxExchangeEnvelopes {
			return ErrLimit
		}
		if sent < cached.exchange.SentSequence || cursor < cached.exchange.Cursor {
			return ErrExchange
		}
		nextCommands := make(map[string]bool, len(cached.commands)+len(entries))
		for k, v := range cached.commands {
			nextCommands[k] = v
		}
		nextSeq, nextWireBytes, err := validateJournalEntries(cached.exchange.Binding.DeviceID, entries, cached.sequence, cached.wireBytes, nextCommands)
		if err != nil {
			return err
		}
		if sent > nextSeq {
			return ErrExchange
		}
		nextRS := cached.replayState.Clone()
		promoted := false
		defer func() {
			if !promoted {
				nextRS.Close()
			}
		}()
		for _, entry := range entries {
			if err := nextRS.Append(entry.Wire); err != nil {
				return err
			}
		}
		if confirmed.ValidateData != nil {
			if err := nextRS.ValidateAll(confirmed.ValidateData); err != nil {
				return err
			}
		}
		if nextRS.WriterSeq(cached.exchange.Binding.DeviceID) != nextSeq {
			return ErrExchange
		}
		nextExchange := cloneExchangeState(cached.exchange)
		for _, entry := range entries {
			entry.Wire = bytes.Clone(entry.Wire)
			nextExchange.Journal = append(nextExchange.Journal, entry)
		}
		nextExchange.SentSequence, nextExchange.Cursor = sent, cursor
		nextData := &state{Exchange: nextExchange}
		newEnvHash, err := s.writeEncoded(ctx, tx, generation+1, nextData, true)
		if err != nil {
			return storageError(err)
		}
		if err := s.commit(tx); err != nil {
			return err
		}
		promoted = true
		s.cache = &exchangeCache{
			generation:   generation + 1,
			envelopeHash: newEnvHash,
			contextHash:  ctxHash,
			exchange:     nextExchange,
			replayState:  nextRS,
			sequence:     nextSeq,
			wireBytes:    nextWireBytes,
			commands:     nextCommands,
		}
		return nil
	}

	plaintext, err := openState(&s.key, identity, generation, rawEnvelope)
	if err != nil {
		return storageError(err)
	}
	defer clear(plaintext)
	data, _, err := decodeState(plaintext)
	if err != nil {
		return storageError(err)
	}
	if data.Exchange != nil && data.Exchange.Disconnected {
		return ErrExchangeDisconnected
	}
	if data.Exchange != nil && data.Exchange.Removal != nil {
		return ErrRemovalStaged
	}
	if generation != expected {
		return ErrGeneration
	}
	if generation == math.MaxInt64 || len(entries) > MaxExchangeEnvelopes {
		return ErrLimit
	}
	if data.Exchange == nil {
		if !data.emptyLegacy() {
			return ErrExchangeMode
		}
		data.Exchange = &ExchangeState{Binding: confirmed.Binding}
	}
	e := data.Exchange
	if sent < e.SentSequence || cursor < e.Cursor {
		return ErrExchange
	}
	for _, entry := range entries {
		entry.Wire = bytes.Clone(entry.Wire)
		e.Journal = append(e.Journal, entry)
	}
	e.SentSequence, e.Cursor = sent, cursor
	rs, seq, wireBytes, commands, err := e.buildReplayState(confirmed)
	if err != nil {
		return err
	}
	promoted := false
	defer func() {
		if !promoted {
			rs.Close()
		}
	}()
	newEnvHash, err := s.writeEncoded(ctx, tx, generation+1, data, true)
	if err != nil {
		return storageError(err)
	}
	if err := s.commit(tx); err != nil {
		return err
	}
	promoted = true
	s.cache = &exchangeCache{
		generation:   generation + 1,
		envelopeHash: newEnvHash,
		contextHash:  ctxHash,
		exchange:     e,
		replayState:  rs,
		sequence:     seq,
		wireBytes:    wireBytes,
		commands:     commands,
	}
	return nil
}

// DisconnectExchange durably stops exchange while keeping the replica readable.
func (s *Store) DisconnectExchange(ctx context.Context, binding ExchangeBinding, expectedGeneration int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storageError(err)
	}
	defer tx.Rollback()
	identity, generation, data, _, err := s.load(ctx, tx)
	if err != nil {
		return storageError(err)
	}
	if identity != s.identity {
		return ErrAuthentication
	}
	exchange := data.Exchange
	if exchange == nil || exchange.Binding != binding {
		return ErrExchange
	}
	// A lost commit response leaves the caller with the preceding generation.
	if expectedGeneration != generation && (!exchange.Disconnected || expectedGeneration != generation-1) {
		return ErrGeneration
	}
	if exchange.Disconnected {
		return nil
	}
	if generation == math.MaxInt64 {
		return ErrLimit
	}
	exchange.Disconnected = true
	if err := s.write(ctx, tx, generation+1, data); err != nil {
		return storageError(err)
	}
	return s.commit(tx)
}

// ConfirmReconnect saves a verified confirmation for a disconnected exchange.
func (s *Store) ConfirmReconnect(ctx context.Context, binding ExchangeBinding, confirmation ReconnectConfirmation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storageError(err)
	}
	defer tx.Rollback()
	identity, generation, data, _, err := s.load(ctx, tx)
	if err != nil {
		return storageError(err)
	}
	if identity != s.identity {
		return ErrAuthentication
	}
	exchange := data.Exchange
	if exchange == nil || exchange.Binding != binding || !exchange.Disconnected {
		return ErrExchange
	}
	if saved := exchange.ReconnectConfirmation; saved != nil {
		if *saved != confirmation || generation-1 != confirmation.Generation {
			return ErrReconnectConfirmation
		}
		return nil
	}
	if generation != confirmation.Generation {
		return ErrGeneration
	}
	if generation == math.MaxInt64 {
		return ErrLimit
	}
	exchange.ReconnectConfirmation = &confirmation
	if err := s.write(ctx, tx, generation+1, data); err != nil {
		return storageError(err)
	}
	return s.commit(tx)
}

// ReconnectExchange consumes the verified confirmation and opens a new exchange incarnation.
func (s *Store) ReconnectExchange(ctx context.Context, binding ExchangeBinding, expected int64, cursor uint64, confirmation ReconnectConfirmation, id [16]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return storageError(err)
	}
	defer tx.Rollback()
	identity, generation, data, _, err := s.load(ctx, tx)
	if err != nil {
		return storageError(err)
	}
	if identity != s.identity {
		return ErrAuthentication
	}
	e := data.Exchange
	if e == nil || e.Binding != binding || !e.Disconnected || e.Cursor != cursor || id == [16]byte{} || id == e.ReconnectID {
		return ErrExchange
	}
	if e.Removal != nil {
		return ErrRemovalStaged
	}
	if generation != expected {
		return ErrGeneration
	}
	if e.ReconnectConfirmation == nil || *e.ReconnectConfirmation != confirmation || generation-1 != confirmation.Generation {
		return ErrReconnectConfirmation
	}
	if generation == math.MaxInt64 {
		return ErrLimit
	}
	e.Disconnected, e.ReconnectConfirmation, e.ReconnectID = false, nil, id
	if err := s.write(ctx, tx, generation+1, data); err != nil {
		return storageError(err)
	}
	return s.commit(tx)
}
