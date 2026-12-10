package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGetAccountsOmitsSecretsAndPrecomputesHealthInLinearPass(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	const secretPass = "Amber-Falcon-Bridge-River-42"
	const reusedPass = "Unique-Reuse-Secret!99"
	const totpSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

	if err := app.AddAccountDetails(AccountInput{
		Title: "Primary|||Работа", Login: "a@example.test", Password: secretPass, TOTPSecret: totpSecret,
	}); err != nil {
		t.Fatalf("AddAccountDetails 1: %v", err)
	}
	if err := app.AddAccountDetails(AccountInput{
		Title: "Reuse1|||Общие", Login: "b@example.test", Password: reusedPass,
	}); err != nil {
		t.Fatalf("AddAccountDetails 2: %v", err)
	}
	if err := app.AddAccountDetails(AccountInput{
		Title: "Reuse2|||Общие", Login: "c@example.test", Password: reusedPass,
	}); err != nil {
		t.Fatalf("AddAccountDetails 3: %v", err)
	}
	if err := app.AddAccountDetails(AccountInput{
		Title: "Templated|||Общие", Login: "d@example.test", Password: "Password2026!",
	}); err != nil {
		t.Fatalf("AddAccountDetails 4: %v", err)
	}

	summaries, err := app.GetAccounts()
	if err != nil {
		t.Fatalf("GetAccounts: %v", err)
	}
	// Serialized JSON sent to WebView MUST NOT contain any plaintext password or TOTP secret.
	rawJSON, err := json.Marshal(summaries)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	for _, forbidden := range []string{secretPass, reusedPass, totpSecret, "Password2026!"} {
		if strings.Contains(string(rawJSON), forbidden) {
			t.Fatalf("GetAccounts JSON leaked secret %q", forbidden)
		}
	}

	byTitle := map[string]AccountSummary{}
	for _, s := range summaries {
		byTitle[s.Title] = s
	}
	if !byTitle["Primary|||Работа"].HasTOTP || byTitle["Primary|||Работа"].Strength.Tone != "strong" || byTitle["Primary|||Работа"].Weak {
		t.Fatalf("unexpected Primary summary: %+v", byTitle["Primary|||Работа"])
	}
	if !byTitle["Reuse1|||Общие"].Reused || byTitle["Reuse1|||Общие"].ReusedCount != 2 {
		t.Fatalf("expected Reuse1 reusedCount=2, got %+v", byTitle["Reuse1|||Общие"])
	}
	if !byTitle["Templated|||Общие"].Weak || byTitle["Templated|||Общие"].Strength.Tone != "weak" {
		t.Fatalf("expected templated Password2026! to be weak, got %+v", byTitle["Templated|||Общие"])
	}

	// Single-record edit data also never leaks raw TOTP secret.
	editData, err := app.GetAccountForEdit(byTitle["Primary|||Работа"].ID)
	if err != nil {
		t.Fatalf("GetAccountForEdit: %v", err)
	}
	editJSON, _ := json.Marshal(editData)
	if strings.Contains(string(editJSON), totpSecret) {
		t.Fatal("GetAccountForEdit leaked raw TOTP secret")
	}
	if editData.Password != secretPass || !editData.HasTOTP {
		t.Fatalf("unexpected editData: %+v", editData)
	}
}

func TestEvaluatePasswordStrengthConsistentAndPenalizesTemplates(t *testing.T) {
	weakCases := []string{
		"",
		"1234",
		"weak",
		"__proto__",
		"Password2026!",
		"P@ssw0rd!2026",
		"Qwerty123!",
		"Admin2025!",
		"Spring2026!",
		"aaaaAAAA1111!!!!",
		"abcabcabcabc",
		"1234567890123456",
	}
	for _, pw := range weakCases {
		got := evaluatePasswordStrength(pw)
		if !got.Weak || got.Score > 1 || got.Tone != "weak" {
			t.Fatalf("expected %q to be weak, got %+v", pw, got)
		}
	}
	strongCases := []string{
		"Amber-Falcon-Bridge-River-42",
		"Amber-Falcon-River-99!",
		"Synthetic-Strong!123",
		"k9#Vm2!pQ7@xL4&zR8",
	}
	for _, pw := range strongCases {
		got := evaluatePasswordStrength(pw)
		if got.Weak || got.Score != 4 || got.Tone != "strong" {
			t.Fatalf("expected %q to be strong, got %+v", pw, got)
		}
	}
}

func TestCheckAccountsHIBPGroupsPrefixesSendsPaddingAndIgnoresZeroCount(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	// Clear fixture accounts and add deterministic test accounts:
	// two identical breached passwords (must share ONE prefix request) + one padded-only safe password.
	app.mu.Lock()
	app.vault.Accounts = nil
	app.mu.Unlock()
	if err := app.AddAccount("Breached1", "u1", "breached-synth-pw"); err != nil {
		t.Fatal(err)
	}
	if err := app.AddAccount("Breached2", "u2", "breached-synth-pw"); err != nil {
		t.Fatal(err)
	}
	if err := app.AddAccount("SafePadded", "u3", "safe-padded-synth-pw"); err != nil {
		t.Fatal(err)
	}

	hashHex := func(s string) (string, string) {
		sum := sha1.Sum([]byte(s))
		h := strings.ToUpper(hex.EncodeToString(sum[:]))
		return h[:5], h[5:]
	}
	breachedPref, breachedSuf := hashHex("breached-synth-pw")
	safePref, safeSuf := hashHex("safe-padded-synth-pw")

	var reqCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		if r.Header.Get("Add-Padding") != "true" {
			t.Errorf("missing Add-Padding: true header")
		}
		prefix := strings.TrimPrefix(r.URL.Path, "/")
		switch prefix {
		case breachedPref:
			_, _ = w.Write([]byte(breachedSuf + ":42\r\n00000000000000000000000000000000000:0\r\n"))
		case safePref:
			// HIBP padded dummy entry with count :0 MUST NOT be treated as breached!
			_, _ = w.Write([]byte(safeSuf + ":0\r\n"))
		default:
			_, _ = w.Write([]byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n"))
		}
	}))
	defer srv.Close()

	origURL := hibpBaseURL
	origClient := hibpHTTPClient
	hibpBaseURL = srv.URL + "/"
	hibpHTTPClient = srv.Client()
	t.Cleanup(func() {
		hibpBaseURL = origURL
		hibpHTTPClient = origClient
	})

	res, err := app.CheckAccountsHIBP()
	if err != nil {
		t.Fatalf("CheckAccountsHIBP: %v", err)
	}
	if res.Failed {
		t.Fatal("unexpected Failed=true")
	}
	// Two identical passwords share one prefix, so total HTTP requests must be <= 2 (not 3).
	if got := reqCount.Load(); got != 2 {
		t.Fatalf("expected 2 unique-prefix HIBP requests (grouped), got %d", got)
	}
	summaries, _ := app.GetAccounts()
	idByTitle := map[string]string{}
	for _, s := range summaries {
		idByTitle[s.Title] = s.ID
	}
	breachedByID := map[string]bool{}
	for _, item := range res.Results {
		breachedByID[item.ID] = item.Breached
	}
	if !breachedByID[idByTitle["Breached1"]] || !breachedByID[idByTitle["Breached2"]] {
		t.Fatalf("expected both Breached accounts flagged, got %+v", breachedByID)
	}
	if breachedByID[idByTitle["SafePadded"]] {
		t.Fatal("HIBP padded :0 entry was falsely flagged as breached")
	}
}

func TestCheckAccountsHIBPSecondRunPreservesCancelWhenFirstExits(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	app.idleTimeout = 0

	req1Started := make(chan struct{})
	req2Started := make(chan struct{})
	req2Cancelled := make(chan struct{})
	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			close(req1Started)
			<-r.Context().Done()
			return
		}
		if n == 2 {
			close(req2Started)
			<-r.Context().Done()
			close(req2Cancelled)
			return
		}
		_, _ = w.Write([]byte("00000000000000000000000000000000000:0\r\n"))
	}))
	defer srv.Close()

	origURL := hibpBaseURL
	origClient := hibpHTTPClient
	hibpBaseURL = srv.URL + "/"
	hibpHTTPClient = srv.Client()
	t.Cleanup(func() {
		hibpBaseURL = origURL
		hibpHTTPClient = origClient
	})

	done1 := make(chan error, 1)
	go func() {
		_, err := app.CheckAccountsHIBP()
		done1 <- err
	}()
	<-req1Started

	// Start a second HIBP check in the same session: it must cancel #1, and #1's
	// deferred cleanup must NOT erase #2's cancel handle.
	done2 := make(chan error, 1)
	go func() {
		_, err := app.CheckAccountsHIBP()
		done2 <- err
	}()
	<-req2Started
	if err := <-done1; err == nil {
		t.Fatal("expected first HIBP check to be cancelled when second started")
	}

	app.CancelHIBPCheck()
	select {
	case <-req2Cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("CancelHIBPCheck failed to cancel second HIBP request (cancel func was clobbered by first)")
	}
	if err := <-done2; err == nil {
		t.Fatal("expected second HIBP check to return cancellation error")
	}
}
