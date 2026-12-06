package main

import (
	"context"
	"errors"
	"password-saver/internal/syncsession"
)

// Correct access/TLS for the SAME origin, without changing the confirmed
// replica binding or sending a probe. The new session requires fresh opt-in.
func (a *App) UpdateV3RelayAccess(password, code, token, caPEM string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		return err
	}
	d := a.devices
	if d == nil || d.config.Confirmed == nil || d.config.Local {
		return errDeviceWorkspaceClosed
	}
	if len(token) > 64 || len(caPEM) > 64<<10 {
		return errors.New("Слишком длинные настройки доступа")
	}
	v, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil {
		return err
	}
	if v.State.Removal != nil || v.State.Disconnected {
		return errors.New("Завершите подготовленный отзыв или используйте проверенный экспорт отключённой копии")
	}
	copy := *d
	copy.config = d.config
	copy.config.Token, copy.config.CAPEM = token, caPEM
	client, err := copy.relayClient()
	if err != nil {
		return err
	}
	session, err := syncsession.NewStoredSession(context.Background(), d.store, *d.config.Confirmed, client)
	if err != nil {
		return err
	}
	sessionID, err := newChallengeToken()
	if err != nil {
		return err
	}
	if d.session != nil {
		d.session.SetAccess(false, true)
	}
	d.enabled = false
	d.paused = false
	d.config.Token, d.config.CAPEM = token, caPEM
	if err = d.save(); err != nil {
		a.logoutLocked()
		return err
	}
	d.session = session
	d.authID = sessionID
	return nil
}
