package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
	cryptov2 "password-saver/crypto/v2"
)

const (
	twoFABackupCodeCount    = 8
	twoFABackupCodeLen      = 8
	twoFABackupSaltSize     = 16
	twoFABackupCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford Base32 (32 chars)
	twoFABackupDomain       = "PasswordSaver/2fa-backup/v1\x00"
)

var (
	errTwoFANotEnabled      = errors.New("двухфакторная аутентификация не включена")
	errTwoFAResetExpired    = errors.New("подтверждение сброса 2FA истекло")
	errTwoFAResetLockedOnly = errors.New("выйдите из хранилища и закройте другие операции восстановления")
)

// TwoFABackupStatus exposes only non-secret counts of backup codes to the UI.
type TwoFABackupStatus struct {
	Enabled   bool `json:"enabled"`
	Total     int  `json:"total"`
	Remaining int  `json:"remaining"`
}

type twoFAResetChallenge struct {
	token       string
	expires     time.Time
	timer       *time.Timer
	disk        recoveryKeyDisk
	replacement []byte
}

func normalizeTwoFABackupCode(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 32 {
		return "", false
	}
	var out [twoFABackupCodeLen]byte
	n := 0
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c == '-' || c == ' ' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if strings.IndexByte(twoFABackupCodeAlphabet, c) < 0 {
			return "", false
		}
		if n >= twoFABackupCodeLen {
			return "", false
		}
		out[n] = c
		n++
	}
	if n != twoFABackupCodeLen {
		return "", false
	}
	return string(out[:]), true
}

func formatTwoFABackupCode(normalized string) string {
	return normalized[:4] + "-" + normalized[4:]
}

func hashTwoFABackupCode(salt []byte, normalized string) []byte {
	h := sha256.New()
	h.Write([]byte(twoFABackupDomain))
	h.Write(salt)
	h.Write([]byte(normalized))
	return h.Sum(nil)
}

func generateTwoFABackupCodeSet() ([]string, []TwoFABackupCode, error) {
	printable := make([]string, 0, twoFABackupCodeCount)
	stored := make([]TwoFABackupCode, 0, twoFABackupCodeCount)
	seen := make(map[string]struct{}, twoFABackupCodeCount)

	var rnd [twoFABackupCodeLen]byte
	var codeBuf [twoFABackupCodeLen]byte
	defer clear(rnd[:])
	defer clear(codeBuf[:])

	for len(printable) < twoFABackupCodeCount {
		if _, err := rand.Read(rnd[:]); err != nil {
			clear(printable)
			return nil, nil, err
		}
		for i := 0; i < twoFABackupCodeLen; i++ {
			codeBuf[i] = twoFABackupCodeAlphabet[rnd[i]&0x1f]
		}
		norm := string(codeBuf[:])
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}

		salt := make([]byte, twoFABackupSaltSize)
		if _, err := rand.Read(salt); err != nil {
			clear(printable)
			return nil, nil, err
		}
		digest := hashTwoFABackupCode(salt, norm)
		printable = append(printable, formatTwoFABackupCode(norm))
		stored = append(stored, TwoFABackupCode{
			Salt: base64.RawURLEncoding.EncodeToString(salt),
			Hash: base64.RawURLEncoding.EncodeToString(digest),
		})
		clear(salt)
		clear(digest)
	}
	return printable, stored, nil
}

// matchTwoFABackupCode checks candidate against all entries in constant time
// without early exit so index position is not leaked via timing.
func matchTwoFABackupCode(codes []TwoFABackupCode, raw string) int {
	norm, ok := normalizeTwoFABackupCode(raw)
	if !ok || len(codes) == 0 {
		return -1
	}
	matched := -1
	for i, entry := range codes {
		salt, saltErr := base64.RawURLEncoding.Strict().DecodeString(entry.Salt)
		wantHash, hashErr := base64.RawURLEncoding.Strict().DecodeString(entry.Hash)
		if saltErr != nil || hashErr != nil || len(salt) != twoFABackupSaltSize || len(wantHash) != sha256.Size {
			continue
		}
		gotHash := hashTwoFABackupCode(salt, norm)
		eq := subtle.ConstantTimeCompare(gotHash, wantHash) == 1
		clear(gotHash)
		clear(salt)
		if eq && !entry.Used && matched < 0 {
			matched = i
		}
	}
	return matched
}

// ConfirmAndEnable2FAWithBackupCodes enables TOTP and atomically generates 8
// single-use backup codes in the same vault commit, returning them once.
func (a *App) ConfirmAndEnable2FAWithBackupCodes(secret, code string) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deviceWorkspaceExistsLocked() && a.devices == nil {
		return nil, errDeviceWorkspaceClosed
	}
	if a.isLockedLocked() || a.vault == nil {
		return nil, errors.New("хранилище заблокировано")
	}
	if a.vault.TwoFAEnabled {
		return nil, errors.New("двухфакторная аутентификация уже включена")
	}
	if !challengeValid(a.pendingTOTP.secret, a.pendingTOTP.expires, secret) {
		return nil, errors.New("сессия настройки 2FA не найдена или истекла; сгенерируйте новый QR-код")
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return nil, err
	}
	pendingSecret := a.pendingTOTP.secret
	if !totp.Validate(code, pendingSecret) {
		a.recordTOTPFailureLocked()
		return nil, errors.New("неверный код подтверждения")
	}
	printable, stored, err := generateTwoFABackupCodeSet()
	if err != nil {
		return nil, err
	}
	if err := a.persistLoginVaultLocked(func(v *Vault) {
		v.TwoFAEnabled = true
		v.TwoFASecret = pendingSecret
		v.TwoFABackupCodes = stored
	}, true); err != nil {
		clear(printable)
		return nil, err
	}
	a.pendingTOTP = totpSetupChallenge{}
	a.totpFailures = 0
	a.totpBlockedUntil = time.Time{}
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()
	return printable, nil
}

// GetTwoFABackupStatus returns non-secret backup code counts for an unlocked vault.
func (a *App) GetTwoFABackupStatus() (TwoFABackupStatus, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.isLockedLocked() || a.vault == nil {
		return TwoFABackupStatus{}, errors.New("хранилище заблокировано")
	}
	remaining := 0
	for _, c := range a.vault.TwoFABackupCodes {
		if !c.Used {
			remaining++
		}
	}
	return TwoFABackupStatus{
		Enabled:   a.vault.TwoFAEnabled,
		Total:     len(a.vault.TwoFABackupCodes),
		Remaining: remaining,
	}, nil
}

// GenerateTwoFABackupCodes replaces the vault's 2FA backup code set with 8 fresh
// single-use codes. Requires fresh master password and a live 6-digit TOTP code.
func (a *App) GenerateTwoFABackupCodes(currentPassword, totpCode string) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deviceWorkspaceExistsLocked() && a.devices == nil {
		return nil, errDeviceWorkspaceClosed
	}
	if a.isLockedLocked() || a.vault == nil {
		return nil, errors.New("хранилище заблокировано")
	}
	if !a.vault.TwoFAEnabled {
		return nil, errTwoFANotEnabled
	}
	if _, err := a.verifyMasterHintAuthLocked(currentPassword, totpCode); err != nil {
		return nil, err
	}
	printable, stored, err := generateTwoFABackupCodeSet()
	if err != nil {
		return nil, err
	}
	if err := a.persistLoginVaultLocked(func(v *Vault) {
		v.TwoFABackupCodes = stored
	}, true); err != nil {
		clear(printable)
		return nil, err
	}
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()
	return printable, nil
}

// authenticateRecoveryPayloadForReset validates either a live TOTP code or an
// unused 2FA backup code during password recovery. If a backup code is consumed,
// it is marked Used=true in the returned plaintext so the replacement vault burns it.
func (a *App) authenticateRecoveryPayloadForReset(plaintext []byte, code string) ([]byte, error) {
	var vault *Vault
	err := json.Unmarshal(plaintext, &vault)
	defer wipeVault(vault)
	if err != nil || vault == nil {
		return nil, ErrVaultV2Corrupt
	}
	if !vault.TwoFAEnabled {
		a.totpFailures, a.totpBlockedUntil = 0, time.Time{}
		return bytes.Clone(plaintext), nil
	}
	if totp.Validate(code, vault.TwoFASecret) {
		a.totpFailures, a.totpBlockedUntil = 0, time.Time{}
		return bytes.Clone(plaintext), nil
	}
	idx := matchTwoFABackupCode(vault.TwoFABackupCodes, code)
	if idx < 0 {
		a.recordTOTPFailureLocked()
		return nil, errors.New("неверный код 2FA")
	}
	vault.TwoFABackupCodes[idx].Used = true
	updated, err := json.Marshal(vault)
	if err != nil {
		return nil, err
	}
	a.totpFailures, a.totpBlockedUntil = 0, time.Time{}
	return updated, nil
}

// PrepareTwoFAResetByKey verifies BOTH the current master password AND the
// recovery key on a locked local v2 vault, staging a TOTP-disabled container
// behind a single-use confirmation token while preserving recovery slots.
func (a *App) PrepareTwoFAResetByKey(masterPassword, recoveryKey string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.requireTwoFAResetLocked(); err != nil {
		return "", err
	}
	engine, err := a.v2EngineLocked()
	if err != nil {
		return "", err
	}
	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()

	disk, err := captureRecoveryKeyDisk()
	if err != nil {
		return "", err
	}
	if !disk.primary.hash.present {
		return "", ErrVaultV2Corrupt
	}
	session, passPlain, err := engine.Unlock(masterPassword, disk.primary.data)
	if err != nil {
		return "", mapV2RecoveryError(err)
	}
	defer session.Close()
	defer wipeBytes(passPlain)

	keyPlain, err := engine.DecryptWithRecoveryKey(recoveryKey, disk.primary.data)
	if err != nil {
		return "", mapRecoveryKeyError(err)
	}
	defer wipeBytes(keyPlain)
	if !bytes.Equal(passPlain, keyPlain) {
		return "", ErrVaultV2Corrupt
	}
	return a.stageTwoFAResetLocked(engine, session, masterPassword, disk, passPlain)
}

// PrepareTwoFAResetByShares verifies BOTH the current master password AND two
// valid Shamir shares (2-of-3) to stage a TOTP reset.
func (a *App) PrepareTwoFAResetByShares(masterPassword, firstShare, secondShare string) (string, error) {
	key, err := cryptov2.CombineRecoveryKeyShares(firstShare, secondShare)
	if err != nil {
		return "", err
	}
	return a.PrepareTwoFAResetByKey(masterPassword, key)
}

// PrepareTwoFAResetByAuth verifies BOTH the current master password AND the
// registered WebAuthn PRF authenticator to stage a TOTP reset.
func (a *App) PrepareTwoFAResetByAuth(masterPassword string) (string, error) {
	var (
		engine  *cryptov2.Engine
		disk    recoveryKeyDisk
		slot    *cryptov2.AuthRecoverySlot
		credID  []byte
		prfSalt []byte
	)
	err := func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if err := a.requireTwoFAResetLocked(); err != nil {
			return err
		}
		var err error
		engine, err = a.v2EngineLocked()
		if err != nil {
			return err
		}
		vaultActivationMu.Lock()
		defer vaultActivationMu.Unlock()
		v2VaultFileMu.Lock()
		defer v2VaultFileMu.Unlock()

		disk, err = captureRecoveryKeyDisk()
		if err != nil {
			return err
		}
		if !disk.primary.hash.present {
			return ErrVaultV2Corrupt
		}
		// Authenticate master password BEFORE triggering interactive WebAuthn prompt.
		passPlain, err := engine.Decrypt(masterPassword, disk.primary.data)
		if err != nil {
			return mapV2RecoveryError(err)
		}
		defer wipeBytes(passPlain)
		var checkVault Vault
		if err := json.Unmarshal(passPlain, &checkVault); err != nil {
			return ErrVaultV2Corrupt
		}
		enabled := checkVault.TwoFAEnabled
		wipeVault(&checkVault)
		if !enabled {
			return errTwoFANotEnabled
		}
		slot, err = engine.InspectAuthRecoverySlot(disk.primary.data)
		if err != nil {
			return mapAuthRecoveryError(err)
		}
		credID, err = base64.RawURLEncoding.Strict().DecodeString(slot.CredentialID)
		if err != nil || len(credID) == 0 {
			return ErrVaultV2Corrupt
		}
		prfSalt, err = base64.StdEncoding.Strict().DecodeString(slot.PRFSalt)
		if err != nil || len(prfSalt) != cryptov2.SaltSize {
			return ErrVaultV2Corrupt
		}
		return nil
	}()
	if err != nil {
		return "", err
	}

	// Phase 2: run interactive WebAuthn PRF assertion without holding locks.
	prfOutput, err := authRecoveryAssert(0, authRecoveryRPID, credID, prfSalt)
	if err != nil {
		return "", mapAuthRecoveryError(err)
	}
	defer wipeBytes(prfOutput)
	if len(prfOutput) != cryptov2.DEKSize {
		return "", errAuthRecoveryInvalid
	}

	// Phase 3: re-acquire locks, confirm revisions unchanged, verify both factors, stage.
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.requireTwoFAResetLocked(); err != nil {
		return "", err
	}
	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()

	if err := disk.check(disk.primary, disk.backup); err != nil {
		return "", err
	}
	session, passPlain, err := engine.Unlock(masterPassword, disk.primary.data)
	if err != nil {
		return "", mapV2RecoveryError(err)
	}
	defer session.Close()
	defer wipeBytes(passPlain)

	authPlain, err := engine.DecryptWithAuthRecovery(prfOutput, slot.ProfileID, disk.primary.data)
	if err != nil {
		return "", mapAuthRecoveryError(err)
	}
	defer wipeBytes(authPlain)
	if !bytes.Equal(passPlain, authPlain) {
		return "", ErrVaultV2Corrupt
	}
	var parsed Vault
	if err := json.Unmarshal(authPlain, &parsed); err != nil {
		return "", ErrVaultV2Corrupt
	}
	profileMatches := validProfileIDHex(parsed.ProfileID) &&
		subtle.ConstantTimeCompare([]byte(parsed.ProfileID), []byte(slot.ProfileID)) == 1
	wipeVault(&parsed)
	if !profileMatches {
		return "", errAuthRecoveryInvalid
	}
	return a.stageTwoFAResetLocked(engine, session, masterPassword, disk, passPlain)
}

func (a *App) stageTwoFAResetLocked(engine *cryptov2.Engine, session *cryptov2.Session, masterPassword string, disk recoveryKeyDisk, plaintext []byte) (string, error) {
	var vault Vault
	if err := json.Unmarshal(plaintext, &vault); err != nil {
		return "", ErrVaultV2Corrupt
	}
	defer wipeVault(&vault)
	if !vault.TwoFAEnabled {
		return "", errTwoFANotEnabled
	}
	vault.TwoFAEnabled = false
	vault.TwoFASecret = ""
	vault.TwoFABackupCodes = nil

	updatedPlain, err := json.Marshal(&vault)
	if err != nil {
		return "", err
	}
	defer wipeBytes(updatedPlain)

	// Re-seal using the existing DEK session so recovery key / Shamir / WebAuthn PRF
	// slots stay intact while payload gets a fresh AEAD nonce.
	replacement, err := session.Encrypt(updatedPlain)
	if err != nil {
		return "", err
	}
	verified, err := engine.Decrypt(masterPassword, replacement)
	defer wipeBytes(verified)
	if err != nil || !bytes.Equal(verified, updatedPlain) {
		return "", ErrVaultV2Corrupt
	}

	token, err := newChallengeToken()
	if err != nil {
		return "", err
	}
	expires := time.Now().Add(recoveryChallengeLifetime)
	a.pendingTwoFAReset = twoFAResetChallenge{
		token:       token,
		expires:     expires,
		disk:        disk,
		replacement: replacement,
	}
	a.pendingTwoFAReset.timer = time.AfterFunc(time.Until(expires), func() {
		a.CancelTwoFAReset(token)
	})
	return token, nil
}

// ConfirmTwoFAReset commits the staged TOTP-disabled container atomically.
func (a *App) ConfirmTwoFAReset(token string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	pending := a.pendingTwoFAReset
	if !challengeMatches(pending.token, token) {
		return errTwoFAResetExpired
	}
	defer a.clearTwoFAResetLocked()
	if err := a.requireTwoFAResetBaseLocked(); err != nil {
		return err
	}
	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()
	if err := pending.disk.commit(pending.replacement, func() error {
		if !time.Now().Before(pending.expires) {
			return errTwoFAResetExpired
		}
		return nil
	}); err != nil {
		return err
	}
	a.totpFailures, a.totpBlockedUntil = 0, time.Time{}
	return nil
}

func (a *App) CancelTwoFAReset(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if challengeMatches(a.pendingTwoFAReset.token, token) {
		a.clearTwoFAResetLocked()
	}
}

func (a *App) clearTwoFAResetLocked() {
	if a.pendingTwoFAReset.timer != nil {
		a.pendingTwoFAReset.timer.Stop()
	}
	a.pendingTwoFAReset = twoFAResetChallenge{}
}

func (a *App) requireTwoFAResetBaseLocked() error {
	if dir, err := activeVaultStorageDirectory(); err == nil && deviceWorkspaceOnDisk(dir) {
		return errDeviceRekey
	}
	if a.cm != nil || a.v2Session != nil || a.vault != nil || a.twoFAVerified ||
		a.pendingRecover.cm != nil || a.pendingV2Recover.session != nil || a.pendingExternalRestore.token != "" ||
		a.pendingRecoveryKey.token != "" ||
		a.pendingV3Recovery.token != "" ||
		a.backupDialogOpen || a.selectedExternalBackup != "" || a.storageSelectionDialogOpen ||
		a.selectedLegacyStorage.token != "" || a.pendingStorageMigration.token != "" {
		return errTwoFAResetLockedOnly
	}
	return nil
}

func (a *App) requireTwoFAResetLocked() error {
	if err := a.requireTwoFAResetBaseLocked(); err != nil {
		return err
	}
	if a.pendingTwoFAReset.token != "" {
		return errTwoFAResetLockedOnly
	}
	return nil
}
