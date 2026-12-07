package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"path/filepath"
	"time"

	"password-saver/internal/syncpair"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncsession"
)

type deviceReconnect struct {
	point  syncsession.ReconnectCheckpoint
	cursor uint64
	client *syncrelay.Client
	token  string
	stage  string
	review *syncsession.ReconnectMergePreview
	send   *syncsession.ReconnectSendPreview
	proof  *syncsession.ReconnectRelayVerification
}

// DeviceReconnectPreview exposes only the result of an offline verification.
type DeviceReconnectPreview struct {
	Cursor           uint64 `json:"cursor"`
	CheckpointSHA256 string `json:"checkpointSHA256"`
	Comparison       string `json:"comparison"`
	Unsent           int    `json:"unsent"`
	Pending          int    `json:"pending"`
}

// ExportV3ReconnectCheckpoint prepares a file from a verified relay prefix.
// Explicit export permits only GETs; normal exchange remains a separate action.
func (a *App) ExportV3ReconnectCheckpoint(sessionID, password, code string) (string, error) {
	a.mu.Lock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		a.mu.Unlock()
		return "", err
	}
	d := a.devices
	if d == nil || d.config.Confirmed == nil || d.config.Local {
		a.mu.Unlock()
		return "", errDeviceWorkspaceClosed
	}
	if !challengeMatches(d.authID, sessionID) {
		a.mu.Unlock()
		return "", syncsession.ErrSessionChanged
	}
	dialogCtx := a.ctx
	a.mu.Unlock()
	path, err := deviceSaveFile(dialogCtx, "reconnect-checkpoint.cbor")
	if err != nil || path == "" {
		return "", err
	}
	a.mu.Lock()
	if a.devices != d || a.isLockedLocked() {
		a.mu.Unlock()
		return "", ErrVaultSessionClosed
	}
	if !challengeMatches(d.authID, sessionID) {
		a.mu.Unlock()
		return "", syncsession.ErrSessionChanged
	}
	if !d.enabled || d.paused {
		a.mu.Unlock()
		return "", syncsession.ErrSessionInactive
	}
	if d.adminCancel != nil {
		a.mu.Unlock()
		return "", syncsession.ErrRunInProgress
	}
	path, err = externalBackupPath(path, filepath.Dir(a.v2Session.path))
	if err != nil {
		a.mu.Unlock()
		return "", err
	}
	client, err := d.relayClient()
	if err != nil {
		a.mu.Unlock()
		return "", err
	}
	confirmed := *d.config.Confirmed
	confirmed.Checkpoint = bytes.Clone(confirmed.Checkpoint)
	confirmed.EpochKey = bytes.Clone(confirmed.EpochKey)
	defer clear(confirmed.Checkpoint)
	defer clear(confirmed.EpochKey)
	membership := bytes.Clone(d.config.Membership)
	fingerprint := d.config.Fingerprint
	signer := ed25519.NewKeyFromSeed(d.config.Seed)
	defer clear(signer)
	view, err := d.store.ReadExchange(context.Background(), confirmed)
	if err != nil {
		a.mu.Unlock()
		return "", err
	}
	if view.State == nil {
		a.mu.Unlock()
		return "", errV3PairingState
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	d.adminCancel = cancel
	a.mu.Unlock()
	data, err := syncsession.ExportReconnectCheckpoint(ctx, d.store, confirmed, membership, fingerprint, signer,
		func(after uint64, limit int) ([]syncrelay.Entry, error) {
			entries, next, err := client.Pull(ctx, after, limit)
			if err == nil && next != after+uint64(len(entries)) {
				return nil, syncsession.ErrInvalidPage
			}
			return entries, err
		}, view.State.Cursor)
	cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return "", errors.Join(err, ErrVaultSessionClosed)
	}
	d.adminCancel = nil
	if err != nil {
		if errors.Is(err, syncsession.ErrReconnectExportAhead) {
			return "", errors.New("Снимок содержит правки сверх проверенного курсора. Сначала завершите штатный обмен и повторите экспорт")
		}
		return "", err
	}
	if !challengeMatches(d.authID, sessionID) {
		return "", syncsession.ErrSessionChanged
	}
	if !d.enabled || d.paused {
		return "", syncsession.ErrSessionInactive
	}
	current, err := d.store.ReadExchange(context.Background(), confirmed)
	if err != nil {
		return "", err
	}
	if current.Generation != view.Generation {
		return "", syncsession.ErrSessionChanged
	}
	if err := writeFileAtomicNoReplaceChecked(path, data, func() error { return nil }); err != nil {
		return "", err
	}
	return path, nil
}

// ImportV3ReconnectCheckpoint verifies a file against local current-epoch
// membership and keeps authenticated input only in the unlocked Go workspace.
// It neither applies a snapshot nor records consent or enables exchange.
func (a *App) ImportV3ReconnectCheckpoint(sessionID string) (DeviceReconnectPreview, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return DeviceReconnectPreview{}, err
	}
	d := a.devices
	if d == nil || d.config.Confirmed == nil || d.config.Local {
		a.mu.Unlock()
		return DeviceReconnectPreview{}, errDeviceWorkspaceClosed
	}
	if !challengeMatches(d.authID, sessionID) {
		a.mu.Unlock()
		return DeviceReconnectPreview{}, syncsession.ErrSessionChanged
	}
	if d.adminCancel != nil {
		a.mu.Unlock()
		return DeviceReconnectPreview{}, syncsession.ErrRunInProgress
	}
	dialogCtx := a.ctx
	a.mu.Unlock()
	path, err := deviceOpenFile(dialogCtx)
	if err != nil || path == "" {
		return DeviceReconnectPreview{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return DeviceReconnectPreview{}, ErrVaultSessionClosed
	}
	if !challengeMatches(d.authID, sessionID) {
		return DeviceReconnectPreview{}, syncsession.ErrSessionChanged
	}
	if d.adminCancel != nil {
		return DeviceReconnectPreview{}, syncsession.ErrRunInProgress
	}
	data, err := readDeviceFile(path, syncpair.MaxReconnectCheckpointSize)
	if err != nil {
		return DeviceReconnectPreview{}, err
	}
	confirmed := *d.config.Confirmed
	point, cursor, err := syncsession.ImportReconnectCheckpoint(context.Background(), d.store, confirmed, d.config.Membership, d.config.Fingerprint, data)
	if err != nil {
		return DeviceReconnectPreview{}, err
	}
	inspection, err := syncsession.InspectReconnect(context.Background(), d.store, confirmed, point)
	if err != nil {
		clear(point.Wire)
		return DeviceReconnectPreview{}, err
	}
	if d.reconnect != nil {
		clear(d.reconnect.point.Wire)
	}
	d.reconnect = &deviceReconnect{point: point, cursor: cursor}
	comparison := map[syncsession.ReconnectComparison]string{syncsession.ReconnectMatch: "match", syncsession.ReconnectMismatch: "mismatch", syncsession.ReconnectDeferred: "deferred"}[inspection.Comparison]
	return DeviceReconnectPreview{Cursor: cursor, CheckpointSHA256: hex.EncodeToString(point.CheckpointHash[:]), Comparison: comparison, Unsent: inspection.Unsent, Pending: inspection.Pending}, nil
}
