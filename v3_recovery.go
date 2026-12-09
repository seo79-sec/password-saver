package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"
	"unicode/utf8"

	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/replicastore"
)

var (
	errV3RecoveryNotActive = errors.New("рабочая копия v3 не обнаружена; используйте обычное восстановление v2")
	errV3RecoveryBusy      = errors.New("завершите или отмените активную операцию обмена устройств перед изменением ключа восстановления v3")
	errV3RecoveryExpired   = errors.New("подтверждение восстановления рабочей копии v3 истекло")
)

type v3RecoveryResetChallenge struct {
	token             string
	expires           time.Time
	timer             *time.Timer
	disk              recoveryKeyDisk
	replacementVault  []byte
	wsDir             string
	wsOrig            []byte
	wsDigest          [32]byte
	replacementWS     []byte
	hasLocal          bool
	localOrig         []byte
	localDigest       [32]byte
	replacementLocal  []byte
	newPasswordDigest [32]byte
}

type v3RecoveryOp uint8

const (
	v3RecoveryCreatePaper v3RecoveryOp = iota
	v3RecoveryCreateShares
	v3RecoveryVerify
	v3RecoveryDisable
)

// CreateV3RecoveryPaperKeyKit enrolls or rotates a 256-bit Paper Key (PSRK1)
// across BOTH vault.v2.enc and v3-workspace/workspace.v2.enc (and local.v2.enc
// when present), re-wrapping the v3 SQLite replica key atomically under the new
// vault DEK. Returns the Paper Key + QR code once; never writes plaintext keys.
func (a *App) CreateV3RecoveryPaperKeyKit(password, code string) (*PaperKeyKit, error) {
	key, _, err := a.manageV3Recovery(password, code, "", v3RecoveryCreatePaper)
	if err != nil {
		return nil, err
	}
	qr, err := encodeRecoveryQRDataURL(key)
	if err != nil {
		return nil, err
	}
	return &PaperKeyKit{
		Key:         key,
		KeyID:       formatShortKitID(paperKeyIDDomain, key),
		QRCode:      qr,
		CreatedAt:   time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		VaultFormat: "v3 / SQLite + v2 (AES-256-GCM / Argon2id)",
	}, nil
}

// CreateV3RecoverySharesKit enrolls or rotates 2-of-3 Shamir shares (PSRS1)
// across BOTH vault.v2.enc and v3-workspace/workspace.v2.enc (and local.v2.enc
// when present), returning each share paired with an individual QR code PNG.
func (a *App) CreateV3RecoverySharesKit(password, code string) (*RecoverySharesKit, error) {
	_, shares, err := a.manageV3Recovery(password, code, "", v3RecoveryCreateShares)
	if err != nil {
		return nil, err
	}
	cards := make([]RecoveryShareCard, 0, len(shares))
	for i, share := range shares {
		qr, err := encodeRecoveryQRDataURL(share)
		if err != nil {
			clear(shares)
			return nil, err
		}
		cards = append(cards, RecoveryShareCard{
			Index:  i + 1,
			Total:  len(shares),
			Share:  share,
			QRCode: qr,
		})
	}
	return &RecoverySharesKit{
		Shares:      cards,
		KitID:       formatShortKitID(sharesKitIDDomain, shares...),
		CreatedAt:   time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		VaultFormat: "v3 / SQLite + v2 (AES-256-GCM / Argon2id)",
	}, nil
}

// VerifyV3RecoveryKey performs a read-only dry-run check that key opens BOTH
// vault.v2.enc and v3-workspace/workspace.v2.enc (and local.v2.enc if local).
func (a *App) VerifyV3RecoveryKey(password, code, key string) error {
	_, _, err := a.manageV3Recovery(password, code, key, v3RecoveryVerify)
	return err
}

// VerifyV3RecoveryShares combines two 2-of-3 shares and verifies them against
// BOTH vault.v2.enc and v3-workspace/workspace.v2.enc without modifying disk.
func (a *App) VerifyV3RecoveryShares(password, code, first, second string) error {
	key, err := cryptov2.CombineRecoveryKeyShares(first, second)
	if err != nil {
		return err
	}
	return a.VerifyV3RecoveryKey(password, code, key)
}

// DisableV3Recovery revokes the v3 recovery key across vault.v2.enc and
// v3-workspace containers, rotating DEKs and re-wrapping the v3 replica key.
func (a *App) DisableV3Recovery(password, code string) error {
	_, _, err := a.manageV3Recovery(password, code, "", v3RecoveryDisable)
	return err
}

func (a *App) manageV3Recovery(password, code, key string, op v3RecoveryOp) (string, []string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.v2Session == nil || a.vault == nil || a.isLockedLocked() {
		return "", nil, errRecoveryKeyLocked
	}
	if !a.deviceWorkspaceExistsLocked() {
		return "", nil, errV3RecoveryNotActive
	}
	expired := func() bool {
		return a.idleTimeout > 0 && time.Since(a.lastActivity) >= a.idleTimeout
	}
	if expired() {
		a.logoutLocked()
		return "", nil, errRecoveryKeyLocked
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return "", nil, err
	}
	if a.devices != nil && (a.devices.closing || a.devices.adminCancel != nil) {
		return "", nil, errV3RecoveryBusy
	}

	var closeSession bool
	defer func() {
		if closeSession {
			a.logoutLocked()
		}
	}()

	session := a.v2Session
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed || session.crypto == nil || session.engine == nil {
		closeSession = true
		return "", nil, errRecoveryKeyLocked
	}

	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()

	disk, err := captureRecoveryKeyDisk()
	if err != nil {
		return "", nil, err
	}
	paths := vaultPaths(disk.directory)
	if !sameStoragePath(session.path, paths.v2) || !disk.primary.hash.present || disk.primary.hash.digest != session.digest {
		closeSession = true
		return "", nil, ErrVaultSessionChanged
	}

	wsDir := filepath.Join(disk.directory, "v3-workspace")
	if err := validateDeviceDirectory(wsDir, false); err != nil {
		return "", nil, err
	}
	wsPath := filepath.Join(wsDir, "workspace.v2.enc")
	wsOrig, err := readV2File(wsPath)
	if err != nil {
		return "", nil, err
	}
	wsDigest := sha256.Sum256(wsOrig)
	if a.devices != nil && a.devices.revision != wsDigest {
		closeSession = true
		return "", nil, ErrVaultSessionChanged
	}

	oldV2Sess, vaultPlain, err := session.engine.Unlock(password, disk.primary.data)
	if err != nil {
		return "", nil, mapV2RecoveryError(err)
	}
	defer oldV2Sess.Close()
	defer wipeBytes(vaultPlain)

	if err := a.authenticateRecoveryPayload(vaultPlain, code); err != nil {
		return "", nil, err
	}
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()

	wsPlain, err := session.engine.Decrypt(password, wsOrig)
	if err != nil {
		return "", nil, mapV2RecoveryError(err)
	}
	defer wipeBytes(wsPlain)

	var cfg deviceConfig
	if err := json.Unmarshal(wsPlain, &cfg); err != nil || cfg.Version != 1 || (cfg.Role != "owner" && cfg.Role != "recipient") {
		return "", nil, ErrVaultSelectionAmbiguous
	}

	var (
		localPath   string
		localOrig   []byte
		localDigest [32]byte
		localPlain  []byte
	)
	if cfg.Local {
		localPath = filepath.Join(wsDir, "local.v2.enc")
		localOrig, err = readV2File(localPath)
		if err != nil {
			return "", nil, err
		}
		localDigest = sha256.Sum256(localOrig)
		if a.devices != nil && a.devices.localHash != [32]byte{} && a.devices.localHash != localDigest {
			closeSession = true
			return "", nil, ErrVaultSessionChanged
		}
		localPlain, err = session.engine.Decrypt(password, localOrig)
		if err != nil {
			return "", nil, mapV2RecoveryError(err)
		}
		defer wipeBytes(localPlain)
	}

	if op == v3RecoveryVerify {
		if err := verifyRecoveryKeyPayload(session.engine, key, disk.primary.data, vaultPlain); err != nil {
			return "", nil, err
		}
		if err := verifyRecoveryKeyPayload(session.engine, key, wsOrig, wsPlain); err != nil {
			return "", nil, err
		}
		if cfg.Local {
			if err := verifyRecoveryKeyPayload(session.engine, key, localOrig, localPlain); err != nil {
				return "", nil, err
			}
		}
		return "", nil, nil
	}

	// Unwrap the SQLite replica key if this workspace has a replica store.
	var (
		hasReplicaKey bool
		replicaKey    [cryptov2.ReplicaKeySize]byte
	)
	if !cfg.Local && cfg.ID != [16]byte{} && len(cfg.WrappedKey) > 0 {
		replicaKey, err = oldV2Sess.OpenReplicaKey(cfg.ID, cfg.WrappedKey)
		if err != nil {
			return "", nil, err
		}
		defer clear(replicaKey[:])
		hasReplicaKey = true
	}

	var (
		newVaultBytes []byte
		generated     string
		shares        []string
	)
	switch op {
	case v3RecoveryCreatePaper:
		newVaultBytes, generated, err = session.engine.EncryptWithRecoveryKey(password, vaultPlain)
		if err != nil {
			return "", nil, err
		}
	case v3RecoveryCreateShares:
		newVaultBytes, shares, err = session.engine.EncryptWithRecoveryShares(password, vaultPlain)
		if err != nil {
			return "", nil, err
		}
		generated, err = cryptov2.CombineRecoveryKeyShares(shares[0], shares[1])
		if err != nil {
			clear(shares)
			return "", nil, err
		}
	case v3RecoveryDisable:
		newVaultBytes, err = session.engine.Encrypt(password, vaultPlain)
		if err != nil {
			return "", nil, err
		}
	default:
		return "", nil, ErrVaultV2Corrupt
	}

	newV2Sess, verifiedVault, err := session.engine.Unlock(password, newVaultBytes)
	defer wipeBytes(verifiedVault)
	if err != nil || !bytes.Equal(verifiedVault, vaultPlain) {
		newV2Sess.Close()
		clear(shares)
		return "", nil, ErrVaultV2Corrupt
	}
	defer func() { newV2Sess.Close() }()

	if hasReplicaKey {
		rewrapped, err := newV2Sess.WrapReplicaKey(cfg.ID, replicaKey)
		if err != nil {
			clear(shares)
			return "", nil, err
		}
		checkKey, err := newV2Sess.OpenReplicaKey(cfg.ID, rewrapped)
		if err != nil || checkKey != replicaKey {
			clear(checkKey[:])
			clear(shares)
			return "", nil, ErrVaultV2Corrupt
		}
		clear(checkKey[:])
		cfg.WrappedKey = rewrapped
	}

	newWSPlain, err := json.Marshal(cfg)
	if err != nil {
		clear(shares)
		return "", nil, err
	}
	defer wipeBytes(newWSPlain)

	var newWSBytes []byte
	if generated != "" {
		newWSBytes, err = session.engine.EncryptWithProvidedRecoveryKey(password, newWSPlain, generated)
	} else {
		newWSBytes, err = session.engine.Encrypt(password, newWSPlain)
	}
	if err != nil {
		clear(shares)
		return "", nil, err
	}
	newMetaSess, verifiedWS, err := session.engine.Unlock(password, newWSBytes)
	defer wipeBytes(verifiedWS)
	if err != nil || !bytes.Equal(verifiedWS, newWSPlain) {
		newMetaSess.Close()
		clear(shares)
		return "", nil, ErrVaultV2Corrupt
	}
	defer func() { newMetaSess.Close() }()
	if generated != "" {
		if err := verifyRecoveryKeyPayload(session.engine, generated, newVaultBytes, vaultPlain); err != nil {
			clear(shares)
			return "", nil, err
		}
		if err := verifyRecoveryKeyPayload(session.engine, generated, newWSBytes, newWSPlain); err != nil {
			clear(shares)
			return "", nil, err
		}
	}

	var (
		newLocalBytes []byte
		newLocalSess  *cryptov2.Session
	)
	if cfg.Local {
		if generated != "" {
			newLocalBytes, err = session.engine.EncryptWithProvidedRecoveryKey(password, localPlain, generated)
		} else {
			newLocalBytes, err = session.engine.Encrypt(password, localPlain)
		}
		if err != nil {
			clear(shares)
			return "", nil, err
		}
		var verifiedLocal []byte
		newLocalSess, verifiedLocal, err = session.engine.Unlock(password, newLocalBytes)
		defer wipeBytes(verifiedLocal)
		if err != nil || !bytes.Equal(verifiedLocal, localPlain) {
			newLocalSess.Close()
			clear(shares)
			return "", nil, ErrVaultV2Corrupt
		}
		defer func() { newLocalSess.Close() }()
		if generated != "" {
			if err := verifyRecoveryKeyPayload(session.engine, generated, newLocalBytes, localPlain); err != nil {
				clear(shares)
				return "", nil, err
			}
		}
	}

	// Commit workspace files atomically with rollback if vault commit fails.
	if err := commitV3WorkspaceFiles(wsPath, wsOrig, wsDigest, newWSBytes, cfg.Local, localPath, localOrig, localDigest, newLocalBytes, func() error {
		return disk.commit(newVaultBytes, func() error {
			if expired() {
				return errRecoveryKeyLocked
			}
			return nil
		})
	}); err != nil {
		clear(shares)
		closeSession = true
		return "", nil, err
	}

	// Swap live sessions in memory so both vault and open v3 workspace stay consistent.
	session.crypto.Close()
	session.crypto, newV2Sess = newV2Sess, nil
	session.digest = revisionOf(newVaultBytes).digest
	if a.devices != nil {
		if a.devices.meta != nil {
			a.devices.meta.Close()
		}
		a.devices.meta, newMetaSess = newMetaSess, nil
		a.devices.revision = sha256.Sum256(newWSBytes)
		a.devices.config.WrappedKey = append([]byte(nil), cfg.WrappedKey...)
		if cfg.Local && newLocalSess != nil {
			if a.devices.local != nil {
				a.devices.local.Close()
			}
			a.devices.local, newLocalSess = newLocalSess, nil
			a.devices.localHash = sha256.Sum256(newLocalBytes)
		}
	}
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()

	if op == v3RecoveryCreateShares {
		return "", shares, nil
	}
	return generated, nil, nil
}

func commitV3WorkspaceFiles(
	wsPath string, wsOrig []byte, wsDigest [32]byte, newWS []byte,
	hasLocal bool, localPath string, localOrig []byte, localDigest [32]byte, newLocal []byte,
	commitVault func() error,
) error {
	checkWS := func() error {
		cur, err := readOptionalV2Revision(wsPath)
		if err != nil {
			return err
		}
		if revisionOf(cur).digest != wsDigest {
			return ErrVaultSessionChanged
		}
		return nil
	}
	if err := writeFileAtomicChecked(wsPath, newWS, checkWS); err != nil {
		return err
	}
	rollbackWS := func() {
		_ = writeFileAtomicChecked(wsPath, wsOrig, func() error { return nil })
	}
	if hasLocal {
		checkLocal := func() error {
			cur, err := readOptionalV2Revision(localPath)
			if err != nil {
				return err
			}
			if revisionOf(cur).digest != localDigest {
				return ErrVaultSessionChanged
			}
			return nil
		}
		if err := writeFileAtomicChecked(localPath, newLocal, checkLocal); err != nil {
			rollbackWS()
			return err
		}
	}
	if err := commitVault(); err != nil {
		if hasLocal {
			_ = writeFileAtomicChecked(localPath, localOrig, func() error { return nil })
		}
		rollbackWS()
		return err
	}
	return nil
}

// PrepareV3RecoveryKeyReset verifies a v3 recovery key (Paper Key) against BOTH
// vault.v2.enc and v3-workspace/workspace.v2.enc (plus SQLite replica key or
// local.v2.enc), checks TOTP or 2FA backup code, and stages an atomic master
// password reset for both containers behind a single-use confirmation token.
func (a *App) PrepareV3RecoveryKeyReset(key, code, newPassword, confirmation string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.requireV3RecoveryResetLocked(); err != nil {
		return "", err
	}
	if !utf8.ValidString(newPassword) || utf8.RuneCountInString(newPassword) < 12 {
		return "", errPasswordChangeShort
	}
	if newPassword != confirmation {
		return "", errPasswordChangeMismatch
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
	if !deviceWorkspaceOnDisk(disk.directory) {
		return "", errV3RecoveryNotActive
	}

	wsDir := filepath.Join(disk.directory, "v3-workspace")
	if err := validateDeviceDirectory(wsDir, false); err != nil {
		return "", err
	}
	wsPath := filepath.Join(wsDir, "workspace.v2.enc")
	wsOrig, err := readV2File(wsPath)
	if err != nil {
		return "", err
	}
	wsDigest := sha256.Sum256(wsOrig)

	oldV2Sess, vaultPlain, err := engine.UnlockWithRecoveryKey(key, disk.primary.data)
	if err != nil {
		return "", mapRecoveryKeyError(err)
	}
	defer oldV2Sess.Close()
	defer wipeBytes(vaultPlain)

	updatedVaultPlain, err := a.authenticateRecoveryPayloadForReset(vaultPlain, code)
	if err != nil {
		return "", err
	}
	defer wipeBytes(updatedVaultPlain)

	wsPlain, err := engine.DecryptWithRecoveryKey(key, wsOrig)
	if err != nil {
		return "", mapRecoveryKeyError(err)
	}
	defer wipeBytes(wsPlain)

	var cfg deviceConfig
	if err := json.Unmarshal(wsPlain, &cfg); err != nil || cfg.Version != 1 || (cfg.Role != "owner" && cfg.Role != "recipient") {
		return "", ErrVaultSelectionAmbiguous
	}

	var (
		hasReplicaKey bool
		replicaKey    [cryptov2.ReplicaKeySize]byte
	)
	if !cfg.Local && cfg.ID != [16]byte{} && len(cfg.WrappedKey) > 0 {
		replicaKey, err = oldV2Sess.OpenReplicaKey(cfg.ID, cfg.WrappedKey)
		if err != nil {
			return "", err
		}
		defer clear(replicaKey[:])
		// Verify the actual SQLite replica opens and matches identity before staging.
		dbName := "replica.sqlite"
		if cfg.Confirmed != nil {
			dbName = "exchange.sqlite"
		}
		store, openErr := replicastore.Open(context.Background(), filepath.Join(wsDir, dbName), replicaKey)
		if openErr != nil {
			return "", openErr
		}
		idMatch := store.Identity() == cfg.ID
		_ = store.Close()
		if !idMatch {
			return "", replicastore.ErrAuthentication
		}
		hasReplicaKey = true
	}

	var (
		localOrig   []byte
		localDigest [32]byte
		localPlain  []byte
	)
	if cfg.Local {
		localPath := filepath.Join(wsDir, "local.v2.enc")
		localOrig, err = readV2File(localPath)
		if err != nil {
			return "", err
		}
		localDigest = sha256.Sum256(localOrig)
		localPlain, err = engine.DecryptWithRecoveryKey(key, localOrig)
		if err != nil {
			return "", mapRecoveryKeyError(err)
		}
		defer wipeBytes(localPlain)
	}

	// Build new vault + workspace (+ local) sealed strictly with newPassword (recovery slot consumed).
	replacementVault, err := engine.Encrypt(newPassword, updatedVaultPlain)
	if err != nil {
		return "", err
	}
	newV2Sess, verifiedVault, err := engine.Unlock(newPassword, replacementVault)
	defer wipeBytes(verifiedVault)
	if err != nil || !bytes.Equal(verifiedVault, updatedVaultPlain) {
		newV2Sess.Close()
		return "", ErrVaultV2Corrupt
	}
	defer newV2Sess.Close()

	if hasReplicaKey {
		rewrapped, err := newV2Sess.WrapReplicaKey(cfg.ID, replicaKey)
		if err != nil {
			return "", err
		}
		checkKey, err := newV2Sess.OpenReplicaKey(cfg.ID, rewrapped)
		if err != nil || checkKey != replicaKey {
			clear(checkKey[:])
			return "", ErrVaultV2Corrupt
		}
		clear(checkKey[:])
		cfg.WrappedKey = rewrapped
	}

	newWSPlain, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	defer wipeBytes(newWSPlain)

	replacementWS, err := engine.Encrypt(newPassword, newWSPlain)
	if err != nil {
		return "", err
	}
	verifiedWS, err := engine.Decrypt(newPassword, replacementWS)
	defer wipeBytes(verifiedWS)
	if err != nil || !bytes.Equal(verifiedWS, newWSPlain) {
		return "", ErrVaultV2Corrupt
	}

	var replacementLocal []byte
	if cfg.Local {
		replacementLocal, err = engine.Encrypt(newPassword, localPlain)
		if err != nil {
			return "", err
		}
		verifiedLocal, err := engine.Decrypt(newPassword, replacementLocal)
		defer wipeBytes(verifiedLocal)
		if err != nil || !bytes.Equal(verifiedLocal, localPlain) {
			return "", ErrVaultV2Corrupt
		}
	}

	token, err := newChallengeToken()
	if err != nil {
		return "", err
	}
	expires := time.Now().Add(recoveryChallengeLifetime)
	a.pendingV3Recovery = v3RecoveryResetChallenge{
		token:             token,
		expires:           expires,
		disk:              disk,
		replacementVault:  replacementVault,
		wsDir:             wsDir,
		wsOrig:            wsOrig,
		wsDigest:          wsDigest,
		replacementWS:     replacementWS,
		hasLocal:          cfg.Local,
		localOrig:         localOrig,
		localDigest:       localDigest,
		replacementLocal:  replacementLocal,
		newPasswordDigest: sha256.Sum256([]byte(newPassword)),
	}
	a.pendingV3Recovery.timer = time.AfterFunc(time.Until(expires), func() {
		a.CancelV3RecoveryReset(token)
	})
	return token, nil
}

// PrepareV3RecoverySharesReset combines two 2-of-3 Shamir shares and delegates
// to PrepareV3RecoveryKeyReset.
func (a *App) PrepareV3RecoverySharesReset(first, second, code, newPassword, confirmation string) (string, error) {
	key, err := cryptov2.CombineRecoveryKeyShares(first, second)
	if err != nil {
		return "", err
	}
	return a.PrepareV3RecoveryKeyReset(key, code, newPassword, confirmation)
}

func (a *App) ConfirmV3RecoveryReset(token string) error {
	return a.confirmV3RecoveryReset(token, "", "")
}

func (a *App) ConfirmV3RecoveryResetWithHint(token, hintAction, hintText string) error {
	return a.confirmV3RecoveryReset(token, hintAction, hintText)
}

func (a *App) confirmV3RecoveryReset(token, hintAction, hintText string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	pending := a.pendingV3Recovery
	if !challengeMatches(pending.token, token) {
		return errV3RecoveryExpired
	}
	var cleanedHint string
	if hintAction != "" {
		action, cleaned, err := validateHintActionAndText(hintAction, hintText)
		if err != nil {
			return err
		}
		hintAction, cleanedHint = action, cleaned
	}
	defer a.clearV3RecoveryResetLocked()
	if err := a.requireV3RecoveryBaseLocked(); err != nil {
		return err
	}

	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()

	wsPath := filepath.Join(pending.wsDir, "workspace.v2.enc")
	localPath := filepath.Join(pending.wsDir, "local.v2.enc")
	if err := commitV3WorkspaceFiles(
		wsPath, pending.wsOrig, pending.wsDigest, pending.replacementWS,
		pending.hasLocal, localPath, pending.localOrig, pending.localDigest, pending.replacementLocal,
		func() error {
			return pending.disk.commit(pending.replacementVault, func() error {
				if !time.Now().Before(pending.expires) {
					return errV3RecoveryExpired
				}
				return nil
			})
		},
	); err != nil {
		return err
	}
	if hintAction != "" {
		_ = applyMasterHintAction(pending.disk.directory, hintAction, cleanedHint)
	}
	a.totpFailures, a.totpBlockedUntil = 0, time.Time{}
	return nil
}

func (a *App) CancelV3RecoveryReset(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if challengeMatches(a.pendingV3Recovery.token, token) {
		a.clearV3RecoveryResetLocked()
	}
}

func (a *App) clearV3RecoveryResetLocked() {
	if a.pendingV3Recovery.timer != nil {
		a.pendingV3Recovery.timer.Stop()
	}
	a.pendingV3Recovery = v3RecoveryResetChallenge{}
}

func (a *App) requireV3RecoveryBaseLocked() error {
	if a.cm != nil || a.v2Session != nil || a.vault != nil || a.twoFAVerified ||
		a.pendingRecover.cm != nil || a.pendingV2Recover.session != nil || a.pendingExternalRestore.token != "" ||
		a.pendingRecoveryKey.token != "" || a.pendingTwoFAReset.token != "" ||
		a.backupDialogOpen || a.selectedExternalBackup != "" || a.storageSelectionDialogOpen ||
		a.selectedLegacyStorage.token != "" || a.pendingStorageMigration.token != "" {
		return errRecoveryKeySession
	}
	return a.checkTOTPAttemptsLocked()
}

func (a *App) requireV3RecoveryResetLocked() error {
	if err := a.requireV3RecoveryBaseLocked(); err != nil {
		return err
	}
	if a.pendingV3Recovery.token != "" {
		return errRecoveryKeySession
	}
	return nil
}

// inspectV3WorkspaceRecoveryConfigured checks non-secret container headers to
// determine whether v3-workspace/workspace.v2.enc has a RecoverySlot configured.
func (a *App) inspectV3WorkspaceRecoveryConfigured(directory string) bool {
	wsPath := filepath.Join(directory, "v3-workspace", "workspace.v2.enc")
	raw, err := readV2File(wsPath)
	if err != nil {
		return false
	}
	var hdr struct {
		Recovery *cryptov2.RecoverySlot `json:"recovery"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return false
	}
	return hdr.Recovery != nil
}
