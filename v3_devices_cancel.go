package main

import (
	"context"
	"errors"
	"os"
	"password-saver/internal/replicastore"
	"path/filepath"
)

// Cancel only an unconfigured workspace. No local edit can be accepted before
// its confirmed exchange binding exists. The authenticated source is retained.
func (a *App) CancelV3DeviceSetup(password, code string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		return err
	}
	return a.cancelV3DeviceSetupLocked(password)
}

func (a *App) cancelV3DeviceSetupLocked(password string) error {
	d := a.devices
	if d == nil || d.config.Confirmed != nil || d.config.Local {
		return errors.New("Активную копию отключайте через обмен и проверенный экспорт")
	}
	if d.store != nil {
		view, err := d.store.Read(context.Background())
		if err != nil {
			return err
		}
		if len(view.Outbox) > 0 {
			return replicastore.ErrExchangeMode
		}
	}
	source, err := readV2VaultAt(a.v2Session.path, a.v2Session.engine, password)
	if err != nil {
		return err
	}
	defer func() {
		if source != nil {
			wipeVault(source)
		}
	}()
	resolved, err := filepath.EvalSymlinks(d.dir)
	if err != nil {
		return err
	}
	root, err := filepath.EvalSymlinks(filepath.Dir(a.v2Session.path))
	if err != nil {
		return err
	}
	if !filepath.IsAbs(resolved) || !sameStoragePath(filepath.Dir(resolved), root) || filepath.Base(resolved) != "v3-workspace" {
		return ErrVaultStorageUnsafe
	}
	if err = validateDeviceDirectory(resolved, false); err != nil {
		return err
	}
	d.close()
	a.devices = nil
	if err = os.RemoveAll(resolved); err != nil {
		return err
	}
	wipeVault(a.vault)
	a.vault = source
	source = nil
	return nil
}
