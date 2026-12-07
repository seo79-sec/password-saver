package main

import (
	"bytes"
	"context"
	"errors"
	"time"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncsession"
)

// DeviceReconnectReview carries an opaque capability for the displayed action.
type DeviceReconnectReview struct {
	Generation int64  `json:"generation"`
	Token      string `json:"token"`
	Stage      string `json:"stage"`
	Cursor     uint64 `json:"cursor"`
	Remaining  int    `json:"remaining"`
	Records    int    `json:"records"`
}

// ReviewV3Reconnect explicitly permits only bounded HTTPS reads while unlocked,
// independently of normal exchange opt-in. The imported signed cursor is final.
func (a *App) ReviewV3Reconnect(sessionID string) (DeviceReconnectReview, error) {
	return a.deviceReconnectNetwork(sessionID, "", func(ctx context.Context, d *deviceReconnect, store *replicastore.Store, c replicastore.ExchangeContext) (*syncsession.Session, error) {
		view, err := store.ReadExchange(ctx, c)
		if err != nil {
			return nil, err
		}
		d.review, d.send, d.proof = nil, nil, nil
		if replicastore.CheckReconnectMerge(view, c) == nil && view.State.ReconnectMergeReceipt.CheckpointHash == d.point.CheckpointHash && view.State.Cursor == d.cursor {
			send, err := syncsession.PrepareReconnectSend(ctx, store, c, d.client)
			if err != nil {
				return nil, err
			}
			d.send = &send
			d.stage = "send"
			return nil, nil
		}
		if view.State != nil && view.State.ReconnectConfirmation != nil && view.State.ReconnectConfirmation.RelayHash != [32]byte{} && view.State.ReconnectConfirmation.CheckpointHash == d.point.CheckpointHash && view.State.Cursor == d.cursor {
			proof, err := syncsession.VerifyReconnectRelayLog(ctx, store, c, d.client)
			if err != nil {
				return nil, err
			}
			d.proof = &proof
			d.stage = "matching"
			return nil, nil
		}
		review, err := syncsession.ReviewReconnect(ctx, store, c, d.point, d.client, d.cursor)
		if err != nil {
			return nil, err
		}
		d.review = &review
		d.stage = "review"
		return nil, nil
	})
}

// ApplyV3ReconnectReview applies only the displayed, source-bound review. The
// replica stays disconnected; opening a session is a separate owner decision.
func (a *App) ApplyV3ReconnectReview(sessionID, token string) (DeviceReconnectReview, error) {
	if token == "" {
		return DeviceReconnectReview{}, syncsession.ErrSessionChanged
	}
	return a.deviceReconnectNetwork(sessionID, token, func(ctx context.Context, d *deviceReconnect, store *replicastore.Store, c replicastore.ExchangeContext) (*syncsession.Session, error) {
		if d.stage != "review" || d.review == nil {
			return nil, syncsession.ErrReconnectNotReady
		}
		if err := syncsession.ApplyReconnectReview(ctx, store, c, d.point, d.client, *d.review); err != nil {
			return nil, err
		}
		if d.review.Unsent > 0 {
			send, err := syncsession.PrepareAppliedReconnectSend(ctx, store, c, d.client, *d.review)
			if err != nil {
				return nil, err
			}
			d.send = &send
			d.stage = "send"
		} else {
			if err := syncsession.ConfirmReviewedReconnect(ctx, store, c, d.point, d.client, *d.review); err != nil {
				return nil, err
			}
			d.stage = "matching"
		}
		return nil, nil
	})
}

// ResumeV3Reconnect consumes matching-point or separate exact-queue consent.
// The returned session remains disabled until opt-in and explicit RunOnce.
func (a *App) ResumeV3Reconnect(sessionID, token string) (DeviceReconnectReview, error) {
	if token == "" {
		return DeviceReconnectReview{}, syncsession.ErrSessionChanged
	}
	return a.deviceReconnectNetwork(sessionID, token, func(ctx context.Context, d *deviceReconnect, store *replicastore.Store, c replicastore.ExchangeContext) (*syncsession.Session, error) {
		var session *syncsession.Session
		var err error
		switch d.stage {
		case "send":
			if d.send == nil {
				return nil, syncsession.ErrReconnectNotReady
			}
			session, err = syncsession.NewReviewedMergeHTTPSSession(ctx, store, c, d.client, d.send.Confirmation())
		case "matching":
			proof, e := syncsession.VerifyReconnectRelayLog(ctx, store, c, d.client)
			if e != nil {
				return nil, e
			}
			if d.proof != nil && *d.proof != proof {
				return nil, replicastore.ErrReconnectConfirmation
			}
			session, err = syncsession.NewReconnectHTTPSSession(ctx, store, c, d.client, proof)
		default:
			return nil, syncsession.ErrReconnectNotReady
		}
		if err != nil {
			return nil, err
		}
		d.stage = "connected"
		return session, nil
	})
}

func (a *App) deviceReconnectNetwork(sessionID, token string, work func(context.Context, *deviceReconnect, *replicastore.Store, replicastore.ExchangeContext) (*syncsession.Session, error)) (DeviceReconnectReview, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return DeviceReconnectReview{}, err
	}
	d := a.devices
	if d == nil || d.config.Local || d.config.Confirmed == nil || d.reconnect == nil {
		a.mu.Unlock()
		return DeviceReconnectReview{}, syncsession.ErrReconnectNotReady
	}
	if !challengeMatches(d.authID, sessionID) || (token != "" && !challengeMatches(d.reconnect.token, token)) {
		a.mu.Unlock()
		return DeviceReconnectReview{}, syncsession.ErrSessionChanged
	}
	if d.adminCancel != nil {
		a.mu.Unlock()
		return DeviceReconnectReview{}, syncsession.ErrRunInProgress
	}
	if d.paused {
		a.mu.Unlock()
		return DeviceReconnectReview{}, syncsession.ErrSessionPaused
	}
	saved := d.reconnect
	copy := *saved
	if token == "" {
		var err error
		copy.client, err = d.relayClient()
		if err != nil {
			a.mu.Unlock()
			return DeviceReconnectReview{}, err
		}
	}
	nextToken, err := newChallengeToken()
	if err != nil {
		a.mu.Unlock()
		return DeviceReconnectReview{}, err
	}
	nextSessionID, err := newChallengeToken()
	if err != nil {
		a.mu.Unlock()
		return DeviceReconnectReview{}, err
	}
	copy.point.Wire = bytes.Clone(copy.point.Wire)
	defer clear(copy.point.Wire)
	c := *d.config.Confirmed
	c.Checkpoint = bytes.Clone(c.Checkpoint)
	c.EpochKey = bytes.Clone(c.EpochKey)
	defer clear(c.Checkpoint)
	defer clear(c.EpochKey)
	initial, err := d.store.ReadExchange(context.Background(), c)
	if err != nil {
		a.mu.Unlock()
		return DeviceReconnectReview{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	d.adminCancel = cancel
	a.mu.Unlock()
	session, err := work(ctx, &copy, d.store, c)
	cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return DeviceReconnectReview{}, errors.Join(err, ErrVaultSessionClosed)
	}
	d.adminCancel = nil
	if err != nil {
		return DeviceReconnectReview{}, err
	}
	if d.reconnect != saved || !challengeMatches(d.authID, sessionID) {
		return DeviceReconnectReview{}, syncsession.ErrSessionChanged
	}
	result := DeviceReconnectReview{Token: nextToken, Stage: copy.stage, Cursor: copy.cursor}
	view, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil {
		return DeviceReconnectReview{}, err
	}
	if d.config.Confirmed.Binding != c.Binding || (token == "" && view.Generation != initial.Generation) {
		return DeviceReconnectReview{}, syncsession.ErrSessionChanged
	}
	saved.client, saved.review, saved.send, saved.proof, saved.stage, saved.token = copy.client, copy.review, copy.send, copy.proof, copy.stage, nextToken
	result.Generation = view.Generation
	if copy.review != nil {
		result.Remaining = copy.review.Unsent
		result.Records = len(copy.review.Records)
	}
	if copy.send != nil {
		result.Remaining = copy.send.Operations
	}
	if session != nil {
		// Network verification used temporary key copies so lock can clear the
		// workspace concurrently. Bind the installed session to workspace-owned
		// buffers, whose lifetime is managed by close(), after the verified commit.
		d.session, err = syncsession.NewStoredSession(context.Background(), d.store, *d.config.Confirmed, copy.client)
		if err != nil {
			return DeviceReconnectReview{}, err
		}
		d.authID = nextSessionID
		d.enabled, d.paused, d.closing = false, false, false
		clear(saved.point.Wire)
		d.reconnect = nil
	}
	if err := a.refreshDeviceAccountsLocked(); err != nil {
		return DeviceReconnectReview{}, err
	}
	return result, nil
}
