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
	if d.adminCancel != nil {
		return syncsession.ErrRunInProgress
	}
	v, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil {
		return err
	}
	candidate := *d
	candidate.config = d.config
	candidate.config.Token, candidate.config.CAPEM = token, caPEM
	client, err := candidate.relayClient()
	if err != nil {
		return err
	}
	var session *syncsession.Session
	if !v.State.Disconnected {
		session, err = syncsession.NewStoredSession(context.Background(), d.store, *d.config.Confirmed, client)
		if err != nil {
			return err
		}
	}
	sessionID, err := newChallengeToken()
	if err != nil {
		session.Close()
		return err
	}
	if d.session != nil {
		d.session.Close()
	}
	d.enabled = false
	d.paused = false
	d.config.Token, d.config.CAPEM = token, caPEM
	if err = d.save(); err != nil {
		session.Close()
		a.logoutLocked()
		return err
	}
	if d.reconnect != nil {
		d.reconnect.client = nil
		d.reconnect.review = nil
		d.reconnect.send = nil
		d.reconnect.proof = nil
		d.reconnect.stage = ""
		d.reconnect.token = ""
		d.reconnect.shortPath = false
		d.reconnect.diffs = nil
	}
	d.lastRun = nil
	d.session = session
	d.authID = sessionID
	return nil
}
