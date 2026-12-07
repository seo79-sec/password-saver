package qrtransfer

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixture(t *testing.T) (*Session, []Record) {
	t.Helper()
	records := []Record{{ID: "synthetic-1", Title: "First", Login: "one@example.test", Password: "synthetic-one"}, {ID: "synthetic-2", Title: "Second", Password: "synthetic-two"}}
	s, err := NewSession("127.0.0.1", records)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, records
}
func phone(t *testing.T, s *Session) *Client {
	t.Helper()
	c, err := NewClient(s.Invitation().Encode())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}
func sameRecords(a, b []Record) bool {
	a = append([]Record{}, a...)
	b = append([]Record{}, b...)
	sort.Slice(a, func(i, j int) bool { return a[i].ID < a[j].ID })
	sort.Slice(b, func(i, j int) bool { return b[i].ID < b[j].ID })
	return reflect.DeepEqual(a, b)
}
func TestTransferApprovalRecipientAndRetry(t *testing.T) {
	s, want := fixture(t)
	a, b := phone(t, s), phone(t, s)
	for _, c := range []*Client{a, b} {
		if err := c.Register(); err != nil {
			t.Fatal(err)
		}
		if records, err := c.Poll(); records != nil || !errors.Is(err, ErrPending) {
			t.Fatal("snapshot was released before confirmation")
		}
	}
	if err := s.Approve(strings.Repeat("0", 64)); err == nil {
		t.Fatal("foreign fingerprint accepted")
	}
	if len(s.Status().Candidates) != 2 {
		t.Fatal("both candidates must be visible to owner")
	}
	if err := s.Approve(a.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	saved := bytes.Clone(s.answer)
	if _, _, err := b.keys.OpenAnswer(saved, a.request, digest(s.invite.Controller), time.Now()); err == nil {
		t.Fatal("encrypted answer opened with another phone's private keys")
	}
	if err := s.Approve(b.Fingerprint()); !errors.Is(err, ErrUsed) {
		t.Fatal("second recipient approved")
	}
	if records, err := b.Poll(); records != nil || err == nil {
		t.Fatal("unapproved phone received a snapshot")
	}
	if err := b.Register(); err == nil {
		t.Fatal("used QR accepted second recipient")
	}
	for range 2 {
		got, err := a.Poll()
		if err != nil || !sameRecords(got, want) {
			t.Fatalf("verified records mismatch: %v", err)
		}
	}
	if !bytes.Equal(saved, s.answer) {
		t.Fatal("retry changed encrypted answer")
	}
	if err := a.Register(); err != nil {
		t.Fatal("same recipient cannot retry registration")
	}
	// Interrupted body consumption must never publish a partial snapshot.
	original := a.http.Transport
	a.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := original.RoundTrip(r)
		if err == nil {
			resp.Body.Close()
			resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(saved[:16]), errorReader{}))
			resp.ContentLength = -1
		}
		return resp, err
	})
	if records, err := a.Poll(); records != nil || err == nil {
		t.Fatal("interrupted response accepted")
	}
	a.http.Transport = original
	if got, err := a.Poll(); err != nil || !sameRecords(got, want) {
		t.Fatal("same phone did not recover after interruption")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestTransferRejectsWrongTrustAndBodies(t *testing.T) {
	s, _ := fixture(t)
	for _, name := range []string{"pin", "controller", "hostname"} {
		t.Run(name, func(t *testing.T) {
			i := s.Invitation()
			switch name {
			case "pin":
				i.Certificate = strings.Repeat("0", 64)
			case "controller":
				i.Controller = strings.Repeat("0", 64)
			case "hostname":
				i.URL = strings.Replace(i.URL, "127.0.0.1", "127.0.0.2", 1)
			}
			c, err := NewClient(i.Encode())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.Register(); err == nil {
				t.Fatalf("invalid %s accepted", name)
			}
		})
	}
	c := phone(t, s)
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequest(http.MethodPost, s.invite.URL+"/request", bytes.NewReader(make([]byte, 513)))
	response, err := c.http.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 413 {
		t.Fatal("oversized request accepted")
	}
	if err := s.Approve(c.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	original := bytes.Clone(s.answer)
	s.answer[len(s.answer)-1] ^= 1
	s.mu.Unlock()
	if got, err := c.Poll(); got != nil || err == nil {
		t.Fatal("damaged signed response accepted")
	}
	s.mu.Lock()
	s.answer = bytes.Repeat([]byte{1}, MaxAnswer+1)
	s.mu.Unlock()
	if got, err := c.Poll(); got != nil || err == nil {
		t.Fatal("oversized answer accepted")
	}
	s.mu.Lock()
	s.answer = original
	s.now = func() time.Time { return time.Now().Add(Lifetime + time.Second) }
	s.mu.Unlock()
	if got, err := c.Poll(); got != nil || err == nil {
		t.Fatal("expired transfer accepted")
	}
}
func TestTransferConcurrentOwnerChoice(t *testing.T) {
	s, _ := fixture(t)
	clients := []*Client{phone(t, s), phone(t, s)}
	for _, c := range clients {
		if err := c.Register(); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	result := make([]error, 2)
	for i := range clients {
		wg.Add(1)
		go func(i int) { defer wg.Done(); result[i] = s.Approve(clients[i].Fingerprint()) }(i)
	}
	wg.Wait()
	winners := 0
	for i, c := range clients {
		records, err := c.Poll()
		if result[i] == nil {
			winners++
			if err != nil || len(records) != 2 {
				t.Fatal("approved phone failed")
			}
		} else if !errors.Is(result[i], ErrUsed) || err == nil || records != nil {
			t.Fatal("unapproved phone obtained snapshot")
		}
	}
	if winners != 1 {
		t.Fatal("not exactly one recipient")
	}
}
func TestInvitationAndCancellation(t *testing.T) {
	s, _ := fixture(t)
	valid := s.Invitation()
	for _, change := range []func(*Invitation){func(i *Invitation) { i.Expires = time.Now().Unix() - 1 }, func(i *Invitation) { i.Version++ }, func(i *Invitation) { i.URL = strings.Replace(i.URL, "https:", "http:", 1) }, func(i *Invitation) { i.URL += "?redirect=evil" }, func(i *Invitation) { i.ID = "other" }} {
		bad := valid
		change(&bad)
		if _, err := NewClient(bad.Encode()); err == nil {
			t.Fatal("invalid invitation accepted")
		}
	}
	for _, text := range []string{valid.Encode() + " ", strings.Repeat("x", 2049)} {
		if _, err := NewClient(text); err == nil {
			t.Fatal("noncanonical invitation accepted")
		}
	}
	c := phone(t, s)
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if got, err := c.Poll(); err == nil || got != nil {
		t.Fatal("cancelled session delivered snapshot")
	}
}

func TestInvitationClockSkewAndExactHostBind(t *testing.T) {
	s, _ := fixture(t)
	now := time.Unix(s.Invitation().Expires, 0).Add(-Lifetime)
	if _, err := ParseInvitation(s.Invitation().Encode(), now.Add(-MaxClockSkew)); err != nil {
		t.Fatalf("invitation within clock skew rejected: %v", err)
	}
	if _, err := ParseInvitation(s.Invitation().Encode(), now.Add(-MaxClockSkew-time.Second)); err == nil {
		t.Fatal("invitation beyond clock skew accepted")
	}
	if _, err := ParseInvitation(s.Invitation().Encode(), time.Unix(s.Invitation().Expires, 0)); err == nil {
		t.Fatal("expired invitation accepted")
	}
}
