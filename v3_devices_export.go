package main

import (
	"crypto/sha256"
	"path/filepath"
)

func (a *App) ExportV3LocalBackup() (string, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return "", err
	}
	d := a.devices
	if d == nil || !d.config.Local {
		a.mu.Unlock()
		return "", errDeviceWorkspaceClosed
	}
	ctx := a.ctx
	a.mu.Unlock()
	path, err := deviceSaveFile(ctx, "local-vault-export.v2.enc")
	if err != nil || path == "" {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return "", ErrVaultSessionClosed
	}
	path, err = externalBackupPath(path, filepath.Dir(a.v2Session.path))
	if err != nil {
		return "", err
	}
	data, err := readV2File(filepath.Join(d.dir, "local.v2.enc"))
	if err != nil {
		return "", err
	}
	if sha256.Sum256(data) != d.localHash {
		return "", ErrVaultSessionChanged
	}
	if err = writeFileAtomicNoReplaceChecked(path, data, func() error { return nil }); err != nil {
		return "", err
	}
	if err = ensureV2FileUnchanged(path, data); err != nil {
		return "", err
	}
	return path, nil
}
