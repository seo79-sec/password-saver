package main

import (
	"encoding/base64"
	"errors"
	"net"
	"sort"

	"github.com/skip2/go-qrcode"
	"password-saver/internal/qrtransfer"
)

type PhoneTransferInvitation struct {
	ID         string `json:"id"`
	QR         string `json:"qr"`
	Invitation string `json:"invitation"`
	Expires    int64  `json:"expires"`
	Count      int    `json:"count"`
}

// PhoneTransferAddresses lists local private IPv4 addresses for an unlocked v2 or active v3 vault.
func (a *App) PhoneTransferAddresses() ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return nil, err
	}
	if a.deviceWorkspaceExistsLocked() && a.devices == nil {
		return nil, errDeviceWorkspaceClosed
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil && ip.To4() != nil && ip.IsPrivate() {
			out = append(out, ip.String())
		}
	}
	sort.Strings(out)
	return out, nil
}

// BeginPhoneTransfer freezes a read-only copy; it does not activate sync or alter membership.
func (a *App) BeginPhoneTransfer(host string) (PhoneTransferInvitation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return PhoneTransferInvitation{}, err
	}
	if a.deviceWorkspaceExistsLocked() && a.devices == nil {
		return PhoneTransferInvitation{}, errDeviceWorkspaceClosed
	}
	accounts, err := a.unlockedAccountsSnapshotLocked()
	if err != nil {
		return PhoneTransferInvitation{}, err
	}
	allowed := host == "127.0.0.1"
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return PhoneTransferInvitation{}, err
	}
	for _, addr := range addrs {
		ip, _, e := net.ParseCIDR(addr.String())
		if e == nil && ip.String() == host {
			allowed = true
		}
	}
	if !allowed {
		return PhoneTransferInvitation{}, errors.New("выберите адрес этого компьютера")
	}
	if a.phoneTransfer != nil {
		a.phoneTransfer.Close()
		a.phoneTransfer = nil
	}
	records := make([]qrtransfer.Record, len(accounts))
	defer clear(records)
	for i, r := range accounts {
		records[i] = qrtransfer.Record{ID: r.ID, Title: r.Title, Login: r.Login, Password: r.Password, UpdatedAt: r.UpdatedAt}
	}
	session, err := qrtransfer.NewSession(host, records)
	if err != nil {
		return PhoneTransferInvitation{}, err
	}
	invitation := session.Invitation()
	text := invitation.Encode()
	png, err := qrcode.Encode(text, qrcode.Medium, 640)
	if err != nil {
		session.Close()
		return PhoneTransferInvitation{}, err
	}
	a.phoneTransfer = session
	return PhoneTransferInvitation{ID: invitation.ID, QR: "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), Invitation: text, Expires: invitation.Expires, Count: len(records)}, nil
}
func (a *App) PhoneTransferStatus(id string) (qrtransfer.Status, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return qrtransfer.Status{}, err
	}
	if a.phoneTransfer == nil || a.phoneTransfer.Invitation().ID != id {
		return qrtransfer.Status{}, errors.New("приглашение закрыто")
	}
	return a.phoneTransfer.Status(), nil
}
func (a *App) ConfirmPhoneTransfer(id, fingerprint string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	if a.phoneTransfer == nil || a.phoneTransfer.Invitation().ID != id {
		return errors.New("приглашение закрыто")
	}
	return a.phoneTransfer.Approve(fingerprint)
}
func (a *App) CancelPhoneTransfer(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.phoneTransfer != nil && a.phoneTransfer.Invitation().ID == id {
		a.phoneTransfer.Close()
		a.phoneTransfer = nil
	}
}
