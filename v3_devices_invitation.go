package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"

	"password-saver/internal/syncpair"
)

// Only public, signed owner metadata crosses the USB drive in an invitation.
// Trust starts with the invitation obtained from the owner's computer; the
// request/answer still require explicit fingerprint confirmation on both PCs.
type deviceInvitation struct {
	Format      string `json:"format"`
	Version     int    `json:"version"`
	Fingerprint string `json:"fingerprint"`
	Membership  []byte `json:"membership"`
}

func parseDeviceInvitation(wire []byte) (deviceInvitation, error) {
	var inv deviceInvitation
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if len(wire) > 4096 || decoder.Decode(&inv) != nil || inv.Format != "passwordsaver-device-invitation" || inv.Version != 1 {
		return inv, errors.New("Неверный формат или версия приглашения — откройте новое приглашение с первого ПК")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return inv, ErrVaultSelectionAmbiguous
	}
	fp, err := deviceFingerprint(inv.Fingerprint)
	if err != nil {
		return inv, err
	}
	_, err = syncpair.VerifyMembership(inv.Membership, nil, fp)
	return inv, err
}

// A choice before preparation is ordinary local UI metadata. Changing an
// existing setup reuses authenticated cancellation and cannot discard a queue.
func (a *App) SelectV3DeviceRole(role, password, code string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	if role != "owner" && role != "recipient" {
		return errV3PairingState
	}
	if a.devices != nil {
		if a.devices.config.Role == role {
			return nil
		}
		if err := a.deviceAuthLocked(password, code); err != nil {
			return err
		}
		if err := a.cancelV3DeviceSetupLocked(password); err != nil {
			return err
		}
	} else if a.deviceWorkspaceExistsLocked() {
		return errDeviceWorkspaceClosed
	}
	if a.deviceMigration != nil {
		cleanupDeviceCandidate(a.deviceMigration.candidate)
		a.deviceMigration = nil
	}
	return a.updateVault(func(v *Vault) { v.DeviceSetupRole = role; v.DeviceInvitation = nil })
}

func (a *App) SaveV3DeviceInvitation() (string, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return "", err
	}
	d := a.devices
	if d == nil || d.config.Role != "owner" || d.config.Confirmed != nil || !bytes.Equal(d.config.Membership, d.config.Initial) || len(d.answer) > 0 {
		a.mu.Unlock()
		return "", errV3PairingState
	}
	inv := deviceInvitation{"passwordsaver-device-invitation", 1, hex.EncodeToString(d.config.Fingerprint[:]), d.config.Initial}
	wire, err := json.Marshal(inv)
	if err == nil {
		_, err = parseDeviceInvitation(wire)
	}
	a.mu.Unlock()
	if err != nil {
		return "", err
	}
	return a.savePreparedDeviceFile(d, "passwordsaver-invitation.json", wire)
}

func (a *App) OpenV3DeviceInvitation() (string, error) {
	a.mu.Lock()
	session, err := a.replicaKeySessionLocked()
	if err != nil {
		a.mu.Unlock()
		return "", err
	}
	if a.deviceWorkspaceExistsLocked() {
		a.mu.Unlock()
		return "", errV3PairingState
	}
	ctx := a.ctx
	a.mu.Unlock()
	path, err := deviceOpenFile(ctx)
	if err != nil || path == "" {
		return "", err
	}
	wire, err := readDeviceFile(path, 4096)
	if err != nil {
		return "", err
	}
	inv, err := parseDeviceInvitation(wire)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	current, err := a.replicaKeySessionLocked()
	if err != nil {
		return "", err
	}
	if current != session || a.deviceWorkspaceExistsLocked() {
		return "", ErrVaultSessionClosed
	}
	err = a.updateVault(func(v *Vault) { v.DeviceSetupRole = "recipient"; v.DeviceInvitation = bytes.Clone(wire) })
	if err != nil {
		return "", err
	}
	return inv.Fingerprint, nil
}

// The prepared bytes and identity remain in Go. Retries retain no credentials,
// and a late choice cannot write after lock/profile replacement.
func (a *App) savePreparedDeviceFile(d *deviceWorkspace, name string, wire []byte) (string, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return "", err
	}
	if a.devices != d || d == nil {
		a.mu.Unlock()
		return "", ErrVaultSessionClosed
	}
	ctx := a.ctx
	data := bytes.Clone(wire)
	a.mu.Unlock()
	defer clear(data)
	path, err := deviceSaveFile(ctx, name)
	if err != nil || path == "" {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err = a.replicaKeySessionLocked(); err != nil {
		return "", err
	}
	if a.devices != d {
		return "", ErrVaultSessionClosed
	}
	if path, err = externalBackupPath(path, filepath.Dir(a.v2Session.path)); err != nil {
		return "", err
	}
	if err = writeFileAtomicNoReplaceChecked(path, data, func() error { return nil }); err != nil {
		return "", err
	}
	return path, nil
}

func (a *App) CreateAndSaveV3DeviceRequest(password, code, fingerprint string) (string, error) {
	digest, err := a.BeginV3DeviceRequest(password, code, fingerprint)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	d := a.devices
	if d == nil {
		a.mu.Unlock()
		return "", ErrVaultSessionClosed
	}
	wire := bytes.Clone(d.request)
	h := sha256.Sum256(wire)
	a.mu.Unlock()
	defer clear(wire)
	if hex.EncodeToString(h[:]) != digest {
		return "", ErrVaultSessionClosed
	}
	return a.savePreparedDeviceFile(d, "passwordsaver-request.cbor", wire)
}

func (a *App) SaveV3DeviceAnswer() (string, error) {
	a.mu.Lock()
	d := a.devices
	if d == nil || d.config.Role != "owner" || d.config.Local || len(d.answer) == 0 {
		a.mu.Unlock()
		return "", errV3PairingState
	}
	m, err := syncpair.VerifySignedMembership(d.config.Membership, d.config.Fingerprint)
	if err != nil || len(m.Header.Members) != 2 {
		a.mu.Unlock()
		return "", errV3PairingState
	}
	wire := bytes.Clone(d.answer)
	a.mu.Unlock()
	defer clear(wire)
	return a.savePreparedDeviceFile(d, "passwordsaver-answer.cbor", wire)
}
