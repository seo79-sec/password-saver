package main

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// HIBPAccountResult reports whether one account's password matched an entry in
// the Have I Been Pwned k-anonymity range API.
type HIBPAccountResult struct {
	ID       string `json:"id"`
	Breached bool   `json:"breached"`
}

// HIBPCheckResult aggregates the k-anonymity breach check performed in Go.
type HIBPCheckResult struct {
	Results []HIBPAccountResult `json:"results"`
	Failed  bool                `json:"failed"`
}

var hibpHTTPClient = &http.Client{Timeout: 15 * time.Second}
var hibpBaseURL = "https://api.pwnedpasswords.com/range/"

// CancelHIBPCheck aborts any in-flight HIBP range lookup.
func (a *App) CancelHIBPCheck() {
	a.mu.Lock()
	cancel := a.hibpCancel
	a.hibpCancel = nil
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// CheckAccountsHIBP checks all unlocked account passwords against Have I Been
// Pwned using k-anonymity (5-char SHA-1 prefixes grouped by unique prefix, with
// Add-Padding: true enabled). Plaintext passwords and full SHA-1 hashes never
// leave Go memory.
func (a *App) CheckAccountsHIBP() (HIBPCheckResult, error) {
	type hibpEntry struct {
		id     string
		suffix string
	}

	a.mu.Lock()
	if a.isLockedLocked() {
		a.mu.Unlock()
		return HIBPCheckResult{}, errors.New("хранилище заблокировано")
	}
	if a.hibpCancel != nil {
		a.hibpCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.hibpRunID++
	runID := a.hibpRunID
	a.hibpCancel = cancel
	lockGen := a.authLockGeneration

	var snapshot []Account
	var err error
	if a.devices != nil && a.vault != nil && len(a.vault.Accounts) > 0 {
		snapshot = append([]Account(nil), a.vault.Accounts...)
	} else {
		var raw []Account
		raw, err = a.unlockedAccountsSnapshotLocked()
		if err == nil {
			snapshot = append([]Account(nil), raw...)
		}
	}
	a.mu.Unlock()

	defer func() {
		cancel()
		a.mu.Lock()
		if a.hibpRunID == runID {
			a.hibpCancel = nil
		}
		a.mu.Unlock()
	}()
	if err != nil {
		return HIBPCheckResult{}, err
	}

	// Group accounts by unique 5-char uppercase SHA-1 prefix.
	prefixOrder := make([]string, 0, len(snapshot))
	byPrefix := make(map[string][]hibpEntry, len(snapshot))
	for _, acc := range snapshot {
		if acc.Password == "" {
			continue
		}
		sum := sha1.Sum([]byte(acc.Password))
		fullHex := strings.ToUpper(hex.EncodeToString(sum[:]))
		prefix := fullHex[:5]
		suffix := fullHex[5:]
		if _, seen := byPrefix[prefix]; !seen {
			prefixOrder = append(prefixOrder, prefix)
		}
		byPrefix[prefix] = append(byPrefix[prefix], hibpEntry{id: acc.ID, suffix: suffix})
	}
	// Clear copied snapshot immediately after hashing.
	clear(snapshot)

	out := HIBPCheckResult{Results: make([]HIBPAccountResult, 0, len(prefixOrder))}
	for _, prefix := range prefixOrder {
		if ctx.Err() != nil {
			return HIBPCheckResult{}, ctx.Err()
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, hibpBaseURL+prefix, nil)
		if reqErr != nil {
			out.Failed = true
			continue
		}
		req.Header.Set("Add-Padding", "true")
		resp, doErr := hibpHTTPClient.Do(req)
		if doErr != nil {
			if ctx.Err() != nil {
				return HIBPCheckResult{}, ctx.Err()
			}
			out.Failed = true
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		_ = resp.Body.Close()
		if ctx.Err() != nil {
			return HIBPCheckResult{}, ctx.Err()
		}
		if resp.StatusCode != http.StatusOK || readErr != nil {
			out.Failed = true
			continue
		}

		// Parse HIBP lines; ignore padded entries with count == 0.
		matchedSuffixes := make(map[string]struct{})
		for _, rawLine := range strings.Split(string(body), "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" {
				continue
			}
			suf, countStr, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			count, convErr := strconv.ParseInt(strings.TrimSpace(countStr), 10, 64)
			if convErr != nil || count <= 0 {
				continue
			}
			matchedSuffixes[strings.ToUpper(strings.TrimSpace(suf))] = struct{}{}
		}
		for _, entry := range byPrefix[prefix] {
			_, breached := matchedSuffixes[entry.suffix]
			out.Results = append(out.Results, HIBPAccountResult{ID: entry.id, Breached: breached})
		}
	}

	// Ensure session was not locked while the check was running.
	a.mu.RLock()
	stale := a.authLockGeneration != lockGen || a.isLockedLocked()
	a.mu.RUnlock()
	if stale {
		return HIBPCheckResult{}, fmt.Errorf("сессия закрыта во время проверки HIBP")
	}
	return out, nil
}
