package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/pquerna/otp/totp"
)

// PasswordHistoryMeta exposes only non-secret revision metadata for a record's
// password history. Actual historical passwords are never sent in bulk lists.
type PasswordHistoryMeta struct {
	Index     int   `json:"index"`
	ChangedAt int64 `json:"changedAt"`
}

// AccountSummary holds non-secret account metadata plus O(N) precomputed
// password hygiene flags. Plaintext passwords, password history secrets, and
// raw TOTP secrets are intentionally omitted from bulk list responses.
type AccountSummary struct {
	ID              string                `json:"id"`
	Title           string                `json:"title"`
	Login           string                `json:"login"`
	URL             string                `json:"url,omitempty"`
	Notes           string                `json:"notes,omitempty"`
	Favorite        bool                  `json:"favorite,omitempty"`
	HasTOTP         bool                  `json:"hasTOTP,omitempty"`
	PasswordHistory []PasswordHistoryMeta `json:"passwordHistory,omitempty"`
	UpdatedAt       int64                 `json:"updatedAt"`
	SyncVersion     string                `json:"syncVersion,omitempty"`
	Strength        PasswordStrengthInfo  `json:"strength"`
	Weak            bool                  `json:"weak"`
	ReusedCount     int                   `json:"reusedCount"`
	Reused          bool                  `json:"reused"`
}

// AccountEditData holds editable fields for a SINGLE account opened in the
// editor modal. Raw TOTP secrets and historical passwords are never returned;
// HasTOTP lets the editor keep, replace, or explicitly remove 2FA without
// exposing the raw Base32 secret to WebView.
type AccountEditData struct {
	ID              string                `json:"id"`
	Title           string                `json:"title"`
	Login           string                `json:"login"`
	Password        string                `json:"password"`
	URL             string                `json:"url,omitempty"`
	Notes           string                `json:"notes,omitempty"`
	Favorite        bool                  `json:"favorite,omitempty"`
	HasTOTP         bool                  `json:"hasTOTP,omitempty"`
	PasswordHistory []PasswordHistoryMeta `json:"passwordHistory,omitempty"`
	UpdatedAt       int64                 `json:"updatedAt"`
	SyncVersion     string                `json:"syncVersion,omitempty"`
}

func buildAccountSummaries(accounts []Account) []AccountSummary {
	if len(accounts) == 0 {
		return []AccountSummary{}
	}
	// Single O(N) pass to count duplicate passwords using SHA-256 digests so
	// we don't retain extra plaintext map keys.
	counts := make(map[[32]byte]int, len(accounts))
	digests := make([][32]byte, len(accounts))
	hasPassword := make([]bool, len(accounts))
	for i, acc := range accounts {
		if acc.Password != "" {
			d := sha256.Sum256([]byte(acc.Password))
			digests[i] = d
			hasPassword[i] = true
			counts[d]++
		}
	}

	out := make([]AccountSummary, len(accounts))
	for i, acc := range accounts {
		strength := evaluatePasswordStrength(acc.Password)
		reusedCount := 0
		if hasPassword[i] {
			reusedCount = counts[digests[i]]
		}
		var hist []PasswordHistoryMeta
		if len(acc.PasswordHistory) > 0 {
			hist = make([]PasswordHistoryMeta, len(acc.PasswordHistory))
			for j, h := range acc.PasswordHistory {
				hist[j] = PasswordHistoryMeta{Index: j, ChangedAt: h.ChangedAt}
			}
		}
		out[i] = AccountSummary{
			ID:              acc.ID,
			Title:           acc.Title,
			Login:           acc.Login,
			URL:             acc.URL,
			Notes:           acc.Notes,
			Favorite:        acc.Favorite,
			HasTOTP:         acc.TOTPSecret != "",
			PasswordHistory: hist,
			UpdatedAt:       acc.UpdatedAt,
			SyncVersion:     acc.SyncVersion,
			Strength:        strength,
			Weak:            strength.Weak,
			ReusedCount:     reusedCount,
			Reused:          reusedCount > 1,
		}
	}
	return out
}

func (a *App) unlockedAccountsSnapshotLocked() ([]Account, error) {
	if a.isLockedLocked() {
		return nil, errors.New("хранилище заблокировано")
	}
	if a.devices != nil {
		return a.devices.accounts(context.Background())
	}
	if a.deviceWorkspaceExistsLocked() {
		return nil, errDeviceWorkspaceClosed
	}
	if a.vault == nil {
		return nil, errors.New("хранилище заблокировано")
	}
	return a.vault.Accounts, nil
}

// GetAccountPassword returns the plaintext password for a SINGLE unlocked
// account when the user explicitly requests to reveal it.
func (a *App) GetAccountPassword(id string) (string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.isLockedLocked() || a.vault == nil {
		return "", errors.New("хранилище заблокировано")
	}
	acc, ok := a.findUnlockedAccountLocked(id)
	if !ok {
		return "", errors.New("запись не найдена")
	}
	return acc.Password, nil
}

// GetAccountHistoryPassword returns one historical password by index for
// fallback copy paths when native protected Windows clipboard is unavailable.
func (a *App) GetAccountHistoryPassword(id string, index int) (string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.isLockedLocked() || a.vault == nil {
		return "", errors.New("хранилище заблокировано")
	}
	acc, ok := a.findUnlockedAccountLocked(id)
	if !ok {
		return "", errors.New("запись не найдена")
	}
	if index < 0 || index >= len(acc.PasswordHistory) {
		return "", errors.New("запись истории паролей не найдена")
	}
	return acc.PasswordHistory[index].Password, nil
}

// GetAccountForEdit loads a single account's editable fields (including its
// current password, without raw TOTP secrets or historical plaintext passwords).
func (a *App) GetAccountForEdit(id string) (AccountEditData, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.isLockedLocked() || a.vault == nil {
		return AccountEditData{}, errors.New("хранилище заблокировано")
	}
	acc, ok := a.findUnlockedAccountLocked(id)
	if !ok {
		return AccountEditData{}, errors.New("запись не найдена")
	}
	var hist []PasswordHistoryMeta
	if len(acc.PasswordHistory) > 0 {
		hist = make([]PasswordHistoryMeta, len(acc.PasswordHistory))
		for i, h := range acc.PasswordHistory {
			hist[i] = PasswordHistoryMeta{Index: i, ChangedAt: h.ChangedAt}
		}
	}
	return AccountEditData{
		ID:              acc.ID,
		Title:           acc.Title,
		Login:           acc.Login,
		Password:        acc.Password,
		URL:             acc.URL,
		Notes:           acc.Notes,
		Favorite:        acc.Favorite,
		HasTOTP:         acc.TOTPSecret != "",
		PasswordHistory: hist,
		UpdatedAt:       acc.UpdatedAt,
		SyncVersion:     acc.SyncVersion,
	}, nil
}

// CopyAccountPassword copies a single account's password directly into the
// protected OS clipboard without passing the plaintext secret through WebView.
func (a *App) CopyAccountPassword(id string, clearAfterSeconds int) error {
	a.mu.RLock()
	if a.isLockedLocked() || a.vault == nil {
		a.mu.RUnlock()
		return errors.New("хранилище заблокировано")
	}
	acc, ok := a.findUnlockedAccountLocked(id)
	lockGen := a.authLockGeneration
	a.mu.RUnlock()
	if !ok {
		return errors.New("запись не найдена")
	}
	return a.copySecretForGeneration(acc.Password, clearAfterSeconds, lockGen)
}

// CopyAccountHistoryPassword copies one historical password directly into the
// protected OS clipboard without exposing it to WebView.
func (a *App) CopyAccountHistoryPassword(id string, index int, clearAfterSeconds int) error {
	a.mu.RLock()
	if a.isLockedLocked() || a.vault == nil {
		a.mu.RUnlock()
		return errors.New("хранилище заблокировано")
	}
	acc, ok := a.findUnlockedAccountLocked(id)
	lockGen := a.authLockGeneration
	a.mu.RUnlock()
	if !ok {
		return errors.New("запись не найдена")
	}
	if index < 0 || index >= len(acc.PasswordHistory) {
		return errors.New("запись истории паролей не найдена")
	}
	return a.copySecretForGeneration(acc.PasswordHistory[index].Password, clearAfterSeconds, lockGen)
}

// CopyAccountTOTPCode computes the current 6-digit TOTP code for an account in
// Go and writes it directly to the protected OS clipboard.
func (a *App) CopyAccountTOTPCode(id string, clearAfterSeconds int) error {
	a.mu.RLock()
	if a.isLockedLocked() || a.vault == nil {
		a.mu.RUnlock()
		return errors.New("хранилище заблокировано")
	}
	acc, ok := a.findUnlockedAccountLocked(id)
	lockGen := a.authLockGeneration
	a.mu.RUnlock()
	if !ok {
		return errors.New("запись не найдена")
	}
	if acc.TOTPSecret == "" {
		return errors.New("для этой записи не настроен TOTP")
	}
	code, err := totp.GenerateCode(acc.TOTPSecret, time.Now())
	if err != nil {
		return errors.New("не удалось сгенерировать код TOTP для записи")
	}
	if clearAfterSeconds <= 0 || clearAfterSeconds > maxClipboardClearSeconds {
		clearAfterSeconds = defaultClipboardClearSeconds
	}
	return a.copySecretForGeneration(code, clearAfterSeconds, lockGen)
}
