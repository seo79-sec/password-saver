package syncsession

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncmerge"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncwire"
)

type durableReconnectHarness struct {
	t       *testing.T
	path    string
	server  *httptest.Server
	relay   *syncrelay.Durable
	mode    atomic.Value
	mu      sync.Mutex
	posts   [][]byte
	pulls   []uint64
	entered chan struct{}
}

func newDurableReconnect(t *testing.T) (*signedReconnectFixture, *durableReconnectHarness, [2]*syncrelay.Client) {
	t.Helper()
	h := &durableReconnectHarness{t: t, path: filepath.Join(t.TempDir(), "relay.sqlite"), entered: make(chan struct{})}
	h.mode.Store("")
	h.start("")
	t.Cleanup(func() { h.server.Close(); _ = h.relay.Close() })
	f := newSignedReconnectFixture(t, h.server.URL)
	var clients [2]*syncrelay.Client
	for i, c := range f.contexts {
		raw := bytes.Repeat([]byte{byte(i + 1)}, 32)
		signedReconnectCheck(t, h.relay.Grant(t.Context(), hex.EncodeToString(c.Binding.DeviceID[:]), raw, i == 0))
		var err error
		clients[i], err = syncrelay.NewClient(h.server.URL, base64.RawURLEncoding.EncodeToString(raw), h.server.Client())
		signedReconnectCheck(t, err)
	}
	return f, h, clients
}

func (h *durableReconnectHarness) start(address string) {
	h.t.Helper()
	var err error
	h.relay, err = syncrelay.OpenDurable(h.path)
	signedReconnectCheck(h.t, err)
	server := httptest.NewUnstartedServer(http.HandlerFunc(h.serve))
	if address != "" {
		_ = server.Listener.Close()
		server.Listener, err = net.Listen("tcp", address)
		signedReconnectCheck(h.t, err)
	}
	server.StartTLS()
	h.server = server
}

func (h *durableReconnectHarness) restart() {
	h.t.Helper()
	address := h.server.Listener.Addr().String()
	h.server.Close()
	signedReconnectCheck(h.t, h.relay.Close())
	h.start(address)
}

func (h *durableReconnectHarness) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	if r.Method == http.MethodGet {
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		h.pulls = append(h.pulls, after)
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v1/envelopes" {
		data, _ := io.ReadAll(r.Body)
		h.posts = append(h.posts, bytes.Clone(data))
		r.Body = io.NopCloser(bytes.NewReader(data))
	}
	h.mu.Unlock()
	mode := h.mode.Load().(string)
	if r.Method == http.MethodGet && mode == "blocked" {
		close(h.entered)
		<-r.Context().Done()
		return
	}
	if r.Method != http.MethodGet || mode == "" {
		h.relay.ServeHTTP(w, r)
		return
	}
	recorder := httptest.NewRecorder()
	h.relay.ServeHTTP(recorder, r)
	if recorder.Code != http.StatusOK {
		w.WriteHeader(recorder.Code)
		return
	}
	data := recorder.Body.Bytes()
	if mode == "interrupted" {
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data[:len(data)/2])
		return
	}
	var page struct {
		Entries []struct {
			Cursor uint64 `json:"cursor"`
			Wire   string `json:"wire"`
		} `json:"entries"`
		Next uint64 `json:"next"`
	}
	_ = json.Unmarshal(data, &page)
	switch mode {
	case "short":
		if len(page.Entries) > 0 {
			page.Entries = page.Entries[:len(page.Entries)-1]
			page.Next = 0
			if len(page.Entries) > 0 {
				page.Next = page.Entries[len(page.Entries)-1].Cursor
			}
		}
	case "history":
		if len(page.Entries) > 0 {
			wire, _ := base64.StdEncoding.DecodeString(page.Entries[0].Wire)
			wire[len(wire)-1] ^= 1
			page.Entries[0].Wire = base64.StdEncoding.EncodeToString(wire)
		}
	case "reordered":
		if len(page.Entries) > 1 {
			page.Entries[0].Wire, page.Entries[1].Wire = page.Entries[1].Wire, page.Entries[0].Wire
		}
	case "gap":
		if len(page.Entries) > 0 {
			page.Entries[0].Cursor++
		}
	}
	_ = json.NewEncoder(w).Encode(page)
}

func prepareDurableReconnect(t *testing.T, f *signedReconnectFixture, clients [2]*syncrelay.Client, queued int, echo, tail bool, common ...int) (ReconnectCheckpoint, uint64, [][]byte) {
	t.Helper()
	ctx := t.Context()
	owner, peer := f.contexts[0], f.contexts[1]
	pushOwner := func(command string) {
		wire, err := QueueLocal(ctx, f.stores[0], owner, f.signers[0], command, queueOperation(command))
		signedReconnectCheck(t, err)
		_, err = clients[0].Push(ctx, wire)
		signedReconnectCheck(t, err)
	}
	count := 2
	if len(common) > 0 && common[0] > 0 {
		count = common[0]
	}
	for i := range count {
		pushOwner("common" + strconv.Itoa(i))
	}
	for i, c := range f.contexts {
		for after := uint64(0); after < uint64(count); {
			page, next, err := clients[i].Pull(ctx, after, int(min(uint64(count)-after, 64)))
			signedReconnectCheck(t, err)
			signedReconnectCheck(t, AcceptPage(ctx, f.stores[i], c, after, page, next))
			after = next
		}
	}
	var local [][]byte
	for i := range queued {
		wire, err := QueueLocal(ctx, f.stores[1], peer, f.signers[1], "queued"+strconv.Itoa(i), queueOperation("queued"+strconv.Itoa(i)))
		signedReconnectCheck(t, err)
		local = append(local, wire)
		if echo {
			_, err = clients[1].Push(ctx, wire)
			signedReconnectCheck(t, err)
		}
	}
	signedReconnectCheck(t, f.stores[1].DisconnectExchange(ctx, peer.Binding, readQueue(t, f.stores[1], peer).Generation))
	if tail {
		pushOwner("remote tail")
	}
	view := readQueue(t, f.stores[0], owner)
	page, next, err := clients[0].Pull(ctx, view.State.Cursor, 64)
	signedReconnectCheck(t, err)
	signedReconnectCheck(t, AcceptPage(ctx, f.stores[0], owner, view.State.Cursor, page, next))
	signedReconnectCheck(t, f.stores[0].CommitExchange(ctx, owner, readQueue(t, f.stores[0], owner).Generation, nil, readQueue(t, f.stores[0], owner).Heads[owner.Binding.DeviceID].Seq, next))
	file, err := ExportReconnectCheckpoint(ctx, f.stores[0], owner, f.membership, f.fingerprint, f.signers[0], func(after uint64, limit int) ([]syncrelay.Entry, error) {
		p, _, e := clients[0].Pull(ctx, after, limit)
		return p, e
	}, next)
	signedReconnectCheck(t, err)
	signedReconnectCheck(t, f.stores[1].Close())
	f.stores[1], err = replicastore.Open(ctx, f.paths[1], queueTestKey)
	signedReconnectCheck(t, err)
	point, cursor, err := ImportReconnectCheckpoint(ctx, f.stores[1], peer, f.membership, f.fingerprint, file)
	signedReconnectCheck(t, err)
	t.Cleanup(func() { clear(point.Wire) })
	return point, cursor, local
}

func queueOperation(value string) syncwire.LocalOperation {
	return syncwire.LocalOperation{RecordID: [16]byte{99}, Action: syncmerge.Put, Data: []byte(value)}
}

func TestHTTPSDurableReconnectAfterRestart(t *testing.T) {
	for _, test := range []struct {
		name       string
		queued     int
		echo, tail bool
		common     int
	}{{"empty queue", 0, false, true, 2}, {"lost acknowledgement", 1, true, true, 2}, {"unsent original bytes", 2, false, true, 2}, {"only local queue", 2, false, false, 2}, {"multiple HTTPS pages", 0, false, true, 65}} {
		t.Run(test.name, func(t *testing.T) {
			f, h, clients := newDurableReconnect(t)
			point, cursor, local := prepareDurableReconnect(t, f, clients, test.queued, test.echo, test.tail, test.common)
			if test.common > 64 {
				wire, err := QueueLocal(t.Context(), f.stores[0], f.contexts[0], f.signers[0], "after signed cursor", queueOperation("after signed cursor"))
				signedReconnectCheck(t, err)
				_, err = clients[0].Push(t.Context(), wire)
				signedReconnectCheck(t, err)
			}
			h.restart()
			c := f.contexts[1]
			store := f.stores[1]
			ctx := t.Context()
			before := readQueue(t, store, c)
			review, err := ReviewReconnect(ctx, store, c, point, clients[1], cursor)
			signedReconnectCheck(t, err)
			if !reflect.DeepEqual(before, readQueue(t, store, c)) {
				t.Fatal("review changed SQLite")
			}
			signedReconnectCheck(t, ApplyReconnectReview(ctx, store, c, point, clients[1], review))
			if readQueue(t, store, c).State.Cursor != cursor {
				t.Fatal("review consumed entries beyond signed cursor")
			}
			var session *Session
			if review.Unsent > 0 {
				signedReconnectCheck(t, store.Close())
				store, err = replicastore.Open(ctx, f.paths[1], queueTestKey)
				signedReconnectCheck(t, err)
				f.stores[1] = store
				send, err := PrepareReconnectSend(ctx, store, c, clients[1])
				signedReconnectCheck(t, err)
				if send.Operations != test.queued {
					t.Fatal("wrong queue consent")
				}
				session, err = NewReviewedMergeHTTPSSession(ctx, store, c, clients[1], send.Confirmation())
				signedReconnectCheck(t, err)
			} else {
				view := readQueue(t, store, c)
				signedReconnectCheck(t, ConfirmReconnect(ctx, store, c, point, replicastore.ReconnectConfirmation{Generation: view.Generation, CheckpointHash: point.CheckpointHash}))
				proof, err := VerifyReconnectRelayLog(ctx, store, c, clients[1])
				signedReconnectCheck(t, err)
				session, err = NewReconnectHTTPSSession(ctx, store, c, clients[1], proof)
				signedReconnectCheck(t, err)
			}
			h.mu.Lock()
			posts, pulls := len(h.posts), len(h.pulls)
			h.mu.Unlock()
			if err := session.RunOnce(ctx); !errors.Is(err, ErrSessionInactive) {
				t.Fatal("new session was enabled")
			}
			session.SetAccess(true, true)
			for range max(review.Unsent, 1) {
				signedReconnectCheck(t, session.RunOnce(ctx))
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.pulls[pulls] != cursor {
				t.Fatalf("working Pull started at %d, want %d", h.pulls[pulls], cursor)
			}
			if review.Unsent > 0 {
				if !reflect.DeepEqual(h.posts[posts:], local) {
					t.Fatal("original queue bytes or order changed")
				}
			} else if len(h.posts) != posts {
				t.Fatal("echo was sent a second time")
			}
		})
	}
}

func TestHTTPSReconnectFailuresPreserveReplica(t *testing.T) {
	f, h, clients := newDurableReconnect(t)
	point, cursor, _ := prepareDurableReconnect(t, f, clients, 2, false, true)
	c := f.contexts[1]
	store := f.stores[1]
	ctx := t.Context()
	review, err := ReviewReconnect(ctx, store, c, point, clients[1], cursor)
	signedReconnectCheck(t, err)
	assertFailure := func(run func() error) {
		t.Helper()
		before := readQueue(t, store, c)
		if err := run(); err == nil {
			t.Fatal("accepted invalid relay")
		}
		if !reflect.DeepEqual(before, readQueue(t, store, c)) {
			t.Fatal("failure changed queue, cursor or generation")
		}
	}
	for _, mode := range []string{"interrupted", "short", "history", "gap"} {
		t.Run(mode, func(t *testing.T) {
			h.mode.Store(mode)
			defer h.mode.Store("")
			assertFailure(func() error { _, err := ReviewReconnect(ctx, store, c, point, clients[1], cursor); return err })
		})
	}
	// Cancel a real in-flight HTTPS read, not only a pre-cancelled context.
	h.mode.Store("blocked")
	blocked, stop := context.WithCancel(ctx)
	defer stop()
	beforeCancel := readQueue(t, store, c)
	done := make(chan error, 1)
	go func() { _, err := ReviewReconnect(blocked, store, c, point, clients[1], cursor); done <- err }()
	select {
	case <-h.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("HTTPS read did not start")
	}
	stop()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled read succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HTTPS cancellation did not finish")
	}
	h.mode.Store("")
	if !reflect.DeepEqual(beforeCancel, readQueue(t, store, c)) {
		t.Fatal("cancelled read changed SQLite")
	}
	badTLS, err := syncrelay.NewClient(h.server.URL, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)), nil)
	signedReconnectCheck(t, err)
	assertFailure(func() error { _, err := ReviewReconnect(ctx, store, c, point, badTLS, cursor); return err })
	other, err := syncrelay.NewClient(h.server.URL, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)), h.server.Client())
	signedReconnectCheck(t, err)
	assertFailure(func() error { return ApplyReconnectReview(ctx, store, c, point, other, review) })
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	assertFailure(func() error { _, err := ReviewReconnect(cancelled, store, c, point, clients[1], cursor); return err })
	signedReconnectCheck(t, ApplyReconnectReview(ctx, store, c, point, clients[1], review))
	send, err := PrepareReconnectSend(ctx, store, c, clients[1])
	signedReconnectCheck(t, err)
	h.mode.Store("reordered")
	assertFailure(func() error {
		_, err := NewReviewedMergeHTTPSSession(ctx, store, c, clients[1], send.Confirmation())
		return err
	})
	h.mode.Store("")
	stale := review
	stale.confirmation.receipt.Generation--
	assertFailure(func() error { return ApplyReconnectReview(ctx, store, c, point, clients[1], stale) })
	// An actual durable revocation between review and final consent retires the
	// token and epoch journal. The final re-read must fail before any local commit.
	raw := bytes.Repeat([]byte{8}, 32)
	signedReconnectCheck(t, clients[0].Revoke(ctx, hex.EncodeToString(c.Binding.DeviceID[:]), [32]byte{1}, sha256.Sum256(raw)))
	assertFailure(func() error {
		_, err := NewReviewedMergeHTTPSSession(ctx, store, c, clients[1], send.Confirmation())
		return err
	})
	h.restart()
	assertFailure(func() error { _, err := PrepareReconnectSend(ctx, store, c, clients[1]); return err })
}

func TestHTTPSMatchingConsentRejectsRevokedToken(t *testing.T) {
	f, h, clients := newDurableReconnect(t)
	point, cursor, _ := prepareDurableReconnect(t, f, clients, 0, false, true)
	c := f.contexts[1]
	store := f.stores[1]
	ctx := t.Context()
	review, err := ReviewReconnect(ctx, store, c, point, clients[1], cursor)
	signedReconnectCheck(t, err)
	signedReconnectCheck(t, ApplyReconnectReview(ctx, store, c, point, clients[1], review))
	signedReconnectCheck(t, ConfirmReconnect(ctx, store, c, point, replicastore.ReconnectConfirmation{Generation: readQueue(t, store, c).Generation, CheckpointHash: point.CheckpointHash}))
	proof, err := VerifyReconnectRelayLog(ctx, store, c, clients[1])
	signedReconnectCheck(t, err)
	before := readQueue(t, store, c)
	signedReconnectCheck(t, clients[0].Revoke(ctx, hex.EncodeToString(c.Binding.DeviceID[:]), [32]byte{2}, sha256.Sum256(bytes.Repeat([]byte{9}, 32))))
	h.restart()
	if session, err := NewReconnectHTTPSSession(ctx, store, c, clients[1], proof); err == nil || session != nil {
		t.Fatal("revoked token opened a matching-point session")
	}
	if !reflect.DeepEqual(before, readQueue(t, store, c)) {
		t.Fatal("failed matching-point confirmation changed SQLite")
	}
}

func TestReconnectPrefixBoundsAndHash(t *testing.T) {
	ctx := t.Context()
	calls := 0
	list := func(after uint64, limit int) ([]syncrelay.Entry, error) {
		calls++
		page := make([]syncrelay.Entry, limit)
		for i := range page {
			page[i] = syncrelay.Entry{Cursor: after + uint64(i) + 1, Wire: []byte{1}}
		}
		return page, nil
	}
	wires, hash, err := readReconnectPrefixList(ctx, list, replicastore.MaxExchangeEnvelopes)
	signedReconnectCheck(t, err)
	if calls != 64 || len(wires) != 4096 {
		t.Fatal("unbounded page count")
	}
	digest := sha256.Sum256([]byte{1})
	want := sha256.Sum256(bytes.Repeat(digest[:], 4096))
	if hash != want {
		t.Fatal("ordered exact-repeat hash changed")
	}
	calls = 0
	if _, _, err := readReconnectPrefixList(ctx, list, 4097); !errors.Is(err, replicastore.ErrLimit) || calls != 0 {
		t.Fatal("position limit checked after reading")
	}
	large := func(after uint64, limit int) ([]syncrelay.Entry, error) {
		page, _ := list(after, limit)
		for i := range page {
			page[i].Wire = make([]byte, syncrelay.MaxEnvelopeSize)
		}
		return page, nil
	}
	if _, _, err := readReconnectPrefixList(ctx, large, 128); !errors.Is(err, replicastore.ErrLimit) {
		t.Fatal("total byte limit not enforced")
	}
}

func TestHTTPSMatchingPrefixHashSurvivesReopen(t *testing.T) {
	f, h, clients := newDurableReconnect(t)
	point, cursor, _ := prepareDurableReconnect(t, f, clients, 0, false, true)
	c := f.contexts[1]
	store := f.stores[1]
	ctx := t.Context()
	review, err := ReviewReconnect(ctx, store, c, point, clients[1], cursor)
	signedReconnectCheck(t, err)
	signedReconnectCheck(t, ApplyReconnectReview(ctx, store, c, point, clients[1], review))
	signedReconnectCheck(t, ConfirmReviewedReconnect(ctx, store, c, point, clients[1], review))
	signedReconnectCheck(t, store.Close())
	store, err = replicastore.Open(ctx, f.paths[1], queueTestKey)
	signedReconnectCheck(t, err)
	f.stores[1] = store
	before := readQueue(t, store, c)
	if before.State.ReconnectConfirmation.RelayHash == [32]byte{} {
		t.Fatal("ordered prefix hash was not persisted")
	}
	h.mode.Store("reordered")
	if _, err := VerifyReconnectRelayLog(ctx, store, c, clients[1]); !errors.Is(err, replicastore.ErrReconnectConfirmation) {
		t.Fatalf("reordered matched snapshot accepted after reopen: %v", err)
	}
	if !reflect.DeepEqual(before, readQueue(t, store, c)) {
		t.Fatal("failed prefix verification changed SQLite")
	}
	h.mode.Store("")
	_, err = VerifyReconnectRelayLog(ctx, store, c, clients[1])
	signedReconnectCheck(t, err)
}

func TestHTTPSReviewRejectsNewGeneration(t *testing.T) {
	f, _, clients := newDurableReconnect(t)
	point, cursor, _ := prepareDurableReconnect(t, f, clients, 0, false, false)
	c := f.contexts[1]
	store := f.stores[1]
	ctx := t.Context()
	review, err := ReviewReconnect(ctx, store, c, point, clients[1], cursor)
	signedReconnectCheck(t, err)
	// Another legitimate local confirmation advances the real SQLite generation.
	signedReconnectCheck(t, ConfirmReconnect(ctx, store, c, point, replicastore.ReconnectConfirmation{Generation: review.Generation, CheckpointHash: point.CheckpointHash}))
	before := readQueue(t, store, c)
	if err := ApplyReconnectReview(ctx, store, c, point, clients[1], review); !errors.Is(err, replicastore.ErrGeneration) {
		t.Fatalf("stale review accepted: %v", err)
	}
	if !reflect.DeepEqual(before, readQueue(t, store, c)) {
		t.Fatal("stale review changed SQLite")
	}
}

func TestHTTPSZeroCursorAuthenticatesToken(t *testing.T) {
	f, h, clients := newDurableReconnect(t)
	ctx := t.Context()
	c := f.contexts[1]
	store := f.stores[1]
	signedReconnectCheck(t, store.DisconnectExchange(ctx, c.Binding, readQueue(t, store, c).Generation))
	file, err := ExportReconnectCheckpoint(ctx, f.stores[0], f.contexts[0], f.membership, f.fingerprint, f.signers[0], f.log.List, 0)
	signedReconnectCheck(t, err)
	point, cursor, err := ImportReconnectCheckpoint(ctx, store, c, f.membership, f.fingerprint, file)
	signedReconnectCheck(t, err)
	defer clear(point.Wire)
	review, err := ReviewReconnect(ctx, store, c, point, clients[1], cursor)
	signedReconnectCheck(t, err)
	signedReconnectCheck(t, ApplyReconnectReview(ctx, store, c, point, clients[1], review))
	signedReconnectCheck(t, ConfirmReviewedReconnect(ctx, store, c, point, clients[1], review))
	proof, err := VerifyReconnectRelayLog(ctx, store, c, clients[1])
	signedReconnectCheck(t, err)
	before := readQueue(t, store, c)
	signedReconnectCheck(t, clients[0].Revoke(ctx, hex.EncodeToString(c.Binding.DeviceID[:]), [32]byte{3}, sha256.Sum256(bytes.Repeat([]byte{9}, 32))))
	if session, err := NewReconnectHTTPSSession(ctx, store, c, clients[1], proof); err == nil || session != nil {
		t.Fatal("zero-cursor confirmation skipped token authentication")
	}
	if !reflect.DeepEqual(before, readQueue(t, store, c)) {
		t.Fatal("zero-cursor rejection changed SQLite")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.pulls) < 3 {
		t.Fatal("empty HTTPS prefix did not authenticate reads")
	}
}
