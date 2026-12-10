package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/replicastore"
)

const (
	v3RecoveryJournalFile   = "v3-recovery-journal.json"
	v3StageVaultFile        = "v3-stage-vault.v2.enc"
	v3StageWorkspaceFile    = "v3-stage-workspace.v2.enc"
	v3StageLocalFile        = "v3-stage-local.v2.enc"
	v3RecoveryJournalMaxLen = 8192
)

type v3RecoveryJournal struct {
	Version            int    `json:"version"`
	Phase              string `json:"phase"` // "staged" | "committed"
	VaultOldSHA256     string `json:"vaultOldSHA256"`
	VaultNewSHA256     string `json:"vaultNewSHA256"`
	WorkspaceOldSHA256 string `json:"workspaceOldSHA256"`
	WorkspaceNewSHA256 string `json:"workspaceNewSHA256"`
	HasLocal           bool   `json:"hasLocal,omitempty"`
	LocalOldSHA256     string `json:"localOldSHA256,omitempty"`
	LocalNewSHA256     string `json:"localNewSHA256,omitempty"`
}

var (
	errV3RecoveryNotActive = errors.New("рабочая копия v3 не обнаружена; используйте обычное восстановление v2")
	errV3RecoveryBusy      = errors.New("завершите или отмените активную операцию обмена устройств перед изменением ключа восстановления v3")
	errV3RecoveryExpired   = errors.New("подтверждение восстановления рабочей копии v3 истекло")
)

type v3RecoveryResetChallenge struct {
	token            string
	expires          time.Time
	timer            *time.Timer
	disk             recoveryKeyDisk
	replacementVault []byte
	wsDir            string
	wsOrig           []byte
	wsDigest         [32]byte
	replacementWS    []byte
	hasLocal         bool
	localOrig        []byte
	localDigest      [32]byte
	replacementLocal []byte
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

func (a *App) v3ExchangeBusyLocked() bool {
	if a.devices == nil {
		return false
	}
	if a.devices.adminCancel != nil {
		return true
	}
	if !a.devices.closing {
		return false
	}
	if a.devices.store != nil && a.devices.config.Confirmed != nil {
		if view, err := a.devices.store.ReadExchange(context.Background(), *a.devices.config.Confirmed); err == nil && view.State != nil && view.State.Disconnected {
			return false
		}
	}
	return true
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
	if a.v3ExchangeBusyLocked() {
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

	if dir, dirErr := activeVaultStorageDirectory(); dirErr == nil {
		if recErr := reconcileV3RecoveryJournalLocked(dir); recErr != nil {
			return "", nil, recErr
		}
	}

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

	// Commit workspace and vault files via a durable recovery journal so an
	// interrupted write or failed rollback can never leave mixed credentials.
	if err := commitV3WorkspaceFiles(
		paths.v2, disk.primary.hash.digest, newVaultBytes, disk.backup,
		wsPath, wsOrig, wsDigest, newWSBytes,
		cfg.Local, localPath, localOrig, localDigest, newLocalBytes,
		func() error {
			return disk.commit(newVaultBytes, func() error {
				if expired() {
					return errRecoveryKeyLocked
				}
				return nil
			})
		},
	); err != nil {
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

func parseSHA256Hex(raw string) ([32]byte, bool) {
	var out [32]byte
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 32 {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

func cleanupV3RecoveryArtifacts(wsDir string) {
	for _, name := range []string{v3RecoveryJournalFile, v3StageVaultFile, v3StageWorkspaceFile, v3StageLocalFile} {
		_ = os.Remove(filepath.Join(wsDir, name))
	}
	_ = syncVaultDirectory(wsDir)
}

func v3FileMatchesDigest(path string, expected [32]byte) (bool, error) {
	cur, err := readOptionalV2Revision(path)
	if err != nil {
		return false, err
	}
	rev := revisionOf(cur)
	return rev.present && rev.digest == expected, nil
}

// reconcileV3RecoveryJournal recovers any interrupted v3 recovery commit before
// opening vault.v2.enc or v3-workspace containers. Callers must NOT hold
// vaultActivationMu or v2VaultFileMu.
func reconcileV3RecoveryJournal(directory string) error {
	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()
	return reconcileV3RecoveryJournalLocked(directory)
}

// reconcileV3RecoveryJournalLocked finishes or cleans up a pending v3 recovery
// transaction. Caller must hold vaultActivationMu and v2VaultFileMu.
func reconcileV3RecoveryJournalLocked(directory string) error {
	if !deviceWorkspaceOnDisk(directory) {
		return nil
	}
	wsDir := filepath.Join(directory, "v3-workspace")
	if err := validateDeviceDirectory(wsDir, false); err != nil {
		return err
	}
	journalPath := filepath.Join(wsDir, v3RecoveryJournalFile)
	raw, err := readStorageFile(journalPath, v3RecoveryJournalMaxLen)
	if errors.Is(err, os.ErrNotExist) {
		// No journal exists; clean up any orphan staged files from an aborted staging step.
		for _, name := range []string{v3StageVaultFile, v3StageWorkspaceFile, v3StageLocalFile} {
			p := filepath.Join(wsDir, name)
			if _, stErr := os.Lstat(p); stErr == nil {
				_ = os.Remove(p)
			}
		}
		return nil
	}
	if err != nil {
		return err
	}

	var j v3RecoveryJournal
	if err := json.Unmarshal(raw, &j); err != nil || j.Version != 1 {
		return ErrVaultV2Corrupt
	}
	vaultOld, ok1 := parseSHA256Hex(j.VaultOldSHA256)
	vaultNew, ok2 := parseSHA256Hex(j.VaultNewSHA256)
	wsOld, ok3 := parseSHA256Hex(j.WorkspaceOldSHA256)
	wsNew, ok4 := parseSHA256Hex(j.WorkspaceNewSHA256)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return ErrVaultV2Corrupt
	}
	var localOld, localNew [32]byte
	if j.HasLocal {
		var ok5, ok6 bool
		localOld, ok5 = parseSHA256Hex(j.LocalOldSHA256)
		localNew, ok6 = parseSHA256Hex(j.LocalNewSHA256)
		if !ok5 || !ok6 {
			return ErrVaultV2Corrupt
		}
	}

	paths := vaultPaths(directory)
	wsPath := filepath.Join(wsDir, "workspace.v2.enc")
	localPath := filepath.Join(wsDir, "local.v2.enc")

	switch j.Phase {
	case "staged":
		// Nothing live should have been promoted yet; verify before cleaning up.
		vIsNew, err := v3FileMatchesDigest(paths.v2, vaultNew)
		if err != nil {
			return err
		}
		wsIsNew, err := v3FileMatchesDigest(wsPath, wsNew)
		if err != nil {
			return err
		}
		localIsNew := false
		if j.HasLocal {
			localIsNew, err = v3FileMatchesDigest(localPath, localNew)
			if err != nil {
				return err
			}
		}
		if vIsNew || wsIsNew || localIsNew {
			return ErrVaultV2Corrupt
		}
		_ = vaultOld
		_ = wsOld
		_ = localOld
		cleanupV3RecoveryArtifacts(wsDir)
		return nil

	case "committed":
		// Roll forward idempotently so vault.v2.enc, vault.v2.enc.bak,
		// workspace.v2.enc, and optional local.v2.enc all converge to NewSHA256.
		applyTarget := func(targetPath, stageName string, expectedOld, expectedNew [32]byte, allowMissing bool) error {
			cur, err := readOptionalV2Revision(targetPath)
			if err != nil {
				return err
			}
			rev := revisionOf(cur)
			if rev.present && rev.digest == expectedNew {
				return nil
			}
			if !allowMissing && (!rev.present || (rev.digest != expectedOld && rev.digest != expectedNew)) {
				return ErrVaultV2Corrupt
			}
			stageBytes, err := readV2File(filepath.Join(wsDir, stageName))
			if err != nil {
				return err
			}
			if sha256.Sum256(stageBytes) != expectedNew {
				return ErrVaultV2Corrupt
			}
			return writeFileAtomicChecked(targetPath, stageBytes, func() error {
				now, err := readOptionalV2Revision(targetPath)
				if err != nil {
					return err
				}
				nowRev := revisionOf(now)
				if nowRev.present && nowRev.digest == expectedNew {
					return nil
				}
				if !allowMissing && (!nowRev.present || nowRev.digest != expectedOld) {
					return ErrVaultSessionChanged
				}
				return nil
			})
		}

		if err := applyTarget(wsPath, v3StageWorkspaceFile, wsOld, wsNew, false); err != nil {
			return err
		}
		if j.HasLocal {
			if err := applyTarget(localPath, v3StageLocalFile, localOld, localNew, false); err != nil {
				return err
			}
		}
		if err := applyTarget(paths.v2+".bak", v3StageVaultFile, vaultOld, vaultNew, true); err != nil {
			return err
		}
		if err := applyTarget(paths.v2, v3StageVaultFile, vaultOld, vaultNew, false); err != nil {
			return err
		}

		// Final verification that every live container (including vault.v2.enc.bak)
		// matches the committed set before deleting the journal.
		for _, check := range []struct {
			path   string
			digest [32]byte
		}{
			{paths.v2, vaultNew},
			{paths.v2 + ".bak", vaultNew},
			{wsPath, wsNew},
		} {
			ok, err := v3FileMatchesDigest(check.path, check.digest)
			if err != nil || !ok {
				return ErrVaultV2Corrupt
			}
		}
		if j.HasLocal {
			ok, err := v3FileMatchesDigest(localPath, localNew)
			if err != nil || !ok {
				return ErrVaultV2Corrupt
			}
		}
		cleanupV3RecoveryArtifacts(wsDir)
		return nil

	default:
		return ErrVaultV2Corrupt
	}
}

var v3WorkspaceWriteFile = writeFileAtomicChecked

func v3BackupMatchesRevision(backupPath string, expected recoveryKeyRevision) (bool, error) {
	cur, err := readOptionalV2Revision(backupPath)
	if err != nil {
		return false, err
	}
	rev := revisionOf(cur)
	if !expected.hash.present {
		return !rev.present, nil
	}
	return rev.present && rev.digest == expected.hash.digest, nil
}

func commitV3WorkspaceFiles(
	vaultPath string, vaultDigest [32]byte, newVault []byte, backupOrig recoveryKeyRevision,
	wsPath string, wsOrig []byte, wsDigest [32]byte, newWS []byte,
	hasLocal bool, localPath string, localOrig []byte, localDigest [32]byte, newLocal []byte,
	commitVault func() error,
) error {
	wsDir := filepath.Dir(wsPath)
	backupPath := vaultPath + ".bak"
	vaultNewDigest := sha256.Sum256(newVault)
	wsNewDigest := sha256.Sum256(newWS)
	var localNewDigest [32]byte
	if hasLocal {
		localNewDigest = sha256.Sum256(newLocal)
	}

	journal := v3RecoveryJournal{
		Version:            1,
		Phase:              "staged",
		VaultOldSHA256:     hex.EncodeToString(vaultDigest[:]),
		VaultNewSHA256:     hex.EncodeToString(vaultNewDigest[:]),
		WorkspaceOldSHA256: hex.EncodeToString(wsDigest[:]),
		WorkspaceNewSHA256: hex.EncodeToString(wsNewDigest[:]),
		HasLocal:           hasLocal,
	}
	if hasLocal {
		journal.LocalOldSHA256 = hex.EncodeToString(localDigest[:])
		journal.LocalNewSHA256 = hex.EncodeToString(localNewDigest[:])
	}

	// Phase 1: durably stage all encrypted target containers inside v3-workspace
	// before touching any live file.
	stageVaultPath := filepath.Join(wsDir, v3StageVaultFile)
	stageWSPath := filepath.Join(wsDir, v3StageWorkspaceFile)
	stageLocalPath := filepath.Join(wsDir, v3StageLocalFile)
	journalPath := filepath.Join(wsDir, v3RecoveryJournalFile)

	if err := v3WorkspaceWriteFile(stageVaultPath, newVault, func() error { return nil }); err != nil {
		cleanupV3RecoveryArtifacts(wsDir)
		return err
	}
	if err := v3WorkspaceWriteFile(stageWSPath, newWS, func() error { return nil }); err != nil {
		cleanupV3RecoveryArtifacts(wsDir)
		return err
	}
	if hasLocal {
		if err := v3WorkspaceWriteFile(stageLocalPath, newLocal, func() error { return nil }); err != nil {
			cleanupV3RecoveryArtifacts(wsDir)
			return err
		}
	}

	stagedBytes, err := json.Marshal(journal)
	if err != nil {
		cleanupV3RecoveryArtifacts(wsDir)
		return err
	}
	if err := v3WorkspaceWriteFile(journalPath, stagedBytes, func() error { return nil }); err != nil {
		cleanupV3RecoveryArtifacts(wsDir)
		return err
	}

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
	checkVaultOrig := func() error {
		cur, err := readOptionalV2Revision(vaultPath)
		if err != nil {
			return err
		}
		if revisionOf(cur).digest != vaultDigest {
			return ErrVaultSessionChanged
		}
		return nil
	}

	if err := checkWS(); err != nil {
		cleanupV3RecoveryArtifacts(wsDir)
		return err
	}
	if hasLocal {
		if err := checkLocal(); err != nil {
			cleanupV3RecoveryArtifacts(wsDir)
			return err
		}
	}
	if err := checkVaultOrig(); err != nil {
		cleanupV3RecoveryArtifacts(wsDir)
		return err
	}

	// Phase 2: record durable "committed" intent before mutating live containers.
	// Single strict invariant from here on: the journal is NEVER removed unless
	// EVERY live target (vault.v2.enc, vault.v2.enc.bak, workspace.v2.enc, and
	// optional local.v2.enc) is verified on disk to be uniformly OLD or NEW.
	journal.Phase = "committed"
	committedBytes, err := json.Marshal(journal)
	if err != nil {
		cleanupV3RecoveryArtifacts(wsDir)
		return err
	}
	if err := v3WorkspaceWriteFile(journalPath, committedBytes, func() error { return nil }); err != nil {
		cleanupV3RecoveryArtifacts(wsDir)
		return err
	}

	allTargetsMatchOld := func() bool {
		if ok, err := v3FileMatchesDigest(vaultPath, vaultDigest); err != nil || !ok {
			return false
		}
		if ok, err := v3BackupMatchesRevision(backupPath, backupOrig); err != nil || !ok {
			return false
		}
		if ok, err := v3FileMatchesDigest(wsPath, wsDigest); err != nil || !ok {
			return false
		}
		if hasLocal {
			if ok, err := v3FileMatchesDigest(localPath, localDigest); err != nil || !ok {
				return false
			}
		}
		return true
	}

	allTargetsMatchNew := func() bool {
		if ok, err := v3FileMatchesDigest(vaultPath, vaultNewDigest); err != nil || !ok {
			return false
		}
		if ok, err := v3FileMatchesDigest(backupPath, vaultNewDigest); err != nil || !ok {
			return false
		}
		if ok, err := v3FileMatchesDigest(wsPath, wsNewDigest); err != nil || !ok {
			return false
		}
		if hasLocal {
			if ok, err := v3FileMatchesDigest(localPath, localNewDigest); err != nil || !ok {
				return false
			}
		}
		return true
	}

	rollbackTargets := func(includeWS, includeLocal, includeBackup bool) error {
		var errs []error
		if includeBackup {
			if backupOrig.hash.present {
				if rbErr := v3WorkspaceWriteFile(backupPath, backupOrig.data, func() error { return nil }); rbErr != nil {
					errs = append(errs, fmt.Errorf("rollback vault.v2.enc.bak: %w", rbErr))
				}
			} else {
				if rmErr := os.Remove(backupPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					errs = append(errs, fmt.Errorf("remove vault.v2.enc.bak: %w", rmErr))
				} else if syncErr := syncVaultDirectory(filepath.Dir(backupPath)); syncErr != nil {
					errs = append(errs, fmt.Errorf("sync vault.v2.enc.bak removal: %w", syncErr))
				}
			}
			if ok, chkErr := v3BackupMatchesRevision(backupPath, backupOrig); chkErr != nil || !ok {
				errs = append(errs, fmt.Errorf("verify rollback vault.v2.enc.bak: %w", errors.Join(chkErr, ErrVaultV2Corrupt)))
			}
		}
		if includeLocal {
			if rbErr := v3WorkspaceWriteFile(localPath, localOrig, func() error { return nil }); rbErr != nil {
				errs = append(errs, fmt.Errorf("rollback local.v2.enc: %w", rbErr))
			} else if ok, chkErr := v3FileMatchesDigest(localPath, localDigest); chkErr != nil || !ok {
				errs = append(errs, fmt.Errorf("verify rollback local.v2.enc: %w", errors.Join(chkErr, ErrVaultV2Corrupt)))
			}
		}
		if includeWS {
			if rbErr := v3WorkspaceWriteFile(wsPath, wsOrig, func() error { return nil }); rbErr != nil {
				errs = append(errs, fmt.Errorf("rollback workspace.v2.enc: %w", rbErr))
			} else if ok, chkErr := v3FileMatchesDigest(wsPath, wsDigest); chkErr != nil || !ok {
				errs = append(errs, fmt.Errorf("verify rollback workspace.v2.enc: %w", errors.Join(chkErr, ErrVaultV2Corrupt)))
			}
		}
		return errors.Join(errs...)
	}

	if err := v3WorkspaceWriteFile(wsPath, newWS, checkWS); err != nil {
		if allTargetsMatchOld() {
			cleanupV3RecoveryArtifacts(wsDir)
			return err
		}
		// wsPath may have been replaced before a directory sync error; roll back
		// and delete the journal ONLY if every file is verified back at OLD.
		rbErr := rollbackTargets(true, false, false)
		if rbErr != nil || !allTargetsMatchOld() {
			return errors.Join(err, fmt.Errorf("откат рабочей копии v3 не завершён; журнал восстановления сохранён: %w", rbErr))
		}
		cleanupV3RecoveryArtifacts(wsDir)
		return err
	}
	if hasLocal {
		if err := v3WorkspaceWriteFile(localPath, newLocal, checkLocal); err != nil {
			localStillOld, chkErr := v3FileMatchesDigest(localPath, localDigest)
			needLocalRollback := chkErr != nil || !localStillOld
			rbErr := rollbackTargets(true, needLocalRollback, false)
			if rbErr != nil || !allTargetsMatchOld() {
				return errors.Join(err, fmt.Errorf("откат рабочей копии v3 не завершён; журнал восстановления сохранён: %w", rbErr))
			}
			cleanupV3RecoveryArtifacts(wsDir)
			return err
		}
	}
	if err := commitVault(); err != nil {
		if allTargetsMatchNew() {
			cleanupV3RecoveryArtifacts(wsDir)
			return err
		}
		vaultNowNew, chkErr := v3FileMatchesDigest(vaultPath, vaultNewDigest)
		if chkErr == nil && vaultNowNew {
			// Primary vault already switched to NEW; keep the committed journal
			// intact so next startup reconciles backup/workspace to NEW.
			return err
		}
		backupStillOld, bChkErr := v3BackupMatchesRevision(backupPath, backupOrig)
		needBackupRollback := bChkErr != nil || !backupStillOld
		rbErr := rollbackTargets(true, hasLocal, needBackupRollback)
		if rbErr != nil || !allTargetsMatchOld() {
			return errors.Join(err, fmt.Errorf("откат рабочей копии v3 не завершён; журнал восстановления сохранён: %w", rbErr))
		}
		cleanupV3RecoveryArtifacts(wsDir)
		return err
	}

	if !allTargetsMatchNew() {
		return ErrVaultV2Corrupt
	}
	cleanupV3RecoveryArtifacts(wsDir)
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

	if dir, dirErr := activeVaultStorageDirectory(); dirErr == nil {
		if recErr := reconcileV3RecoveryJournalLocked(dir); recErr != nil {
			return "", recErr
		}
	}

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
		token:            token,
		expires:          expires,
		disk:             disk,
		replacementVault: replacementVault,
		wsDir:            wsDir,
		wsOrig:           wsOrig,
		wsDigest:         wsDigest,
		replacementWS:    replacementWS,
		hasLocal:         cfg.Local,
		localOrig:        localOrig,
		localDigest:      localDigest,
		replacementLocal: replacementLocal,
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
	return a.confirmV3RecoveryReset(token, "")
}

func (a *App) ConfirmV3RecoveryResetWithHint(token, hintAction, _ string) error {
	return a.confirmV3RecoveryReset(token, hintAction)
}

func (a *App) confirmV3RecoveryReset(token, hintAction string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	pending := a.pendingV3Recovery
	if !challengeMatches(pending.token, token) {
		return errV3RecoveryExpired
	}
	if hintAction != "" {
		action, err := validateRecoveryHintAction(hintAction)
		if err != nil {
			return err
		}
		hintAction = action
	}
	defer a.clearV3RecoveryResetLocked()
	if err := a.requireV3RecoveryBaseLocked(); err != nil {
		return err
	}

	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()

	paths := vaultPaths(pending.disk.directory)
	wsPath := filepath.Join(pending.wsDir, "workspace.v2.enc")
	localPath := filepath.Join(pending.wsDir, "local.v2.enc")
	if err := commitV3WorkspaceFiles(
		paths.v2, pending.disk.primary.hash.digest, pending.replacementVault, pending.disk.backup,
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
	if hintAction != "" && hintAction != "none" {
		_ = applyMasterHintAction(pending.disk.directory, hintAction, "")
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
