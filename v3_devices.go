package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/lansync"
	"password-saver/internal/replicastore"
	"password-saver/internal/syncmerge"
	"password-saver/internal/syncpair"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncsession"
	"password-saver/internal/syncwire"
)

var errDeviceWorkspaceClosed = errors.New("Откройте рабочую копию v3 на экране «Устройства»; локальный исходник не подменяет её")
var errDeviceRekey = errors.New("Сначала отключите обмен и экспортируйте рабочую копию v3; изменение локального способа восстановления выполняйте в отдельном профиле v2")

type deviceMigrationChallenge struct {
	candidate v3MigrationCandidate
	token     string
	expires   time.Time
}
type DeviceMigrationPreview struct {
	Token        string `json:"token"`
	Count        int    `json:"count"`
	SourceSHA256 string `json:"sourceSHA256"`
}
type DevicePeer struct {
	ID    string `json:"id"`
	Owner bool   `json:"owner"`
}
type DeviceConflict struct {
	RecordID string          `json:"recordID"`
	Versions []DeviceVersion `json:"versions"`
}
type DeviceVersion struct {
	ID      string `json:"id"`
	Deleted bool   `json:"deleted"`
	Title   string `json:"title"`
	Login   string `json:"login"`
}
type DeviceExchangeResult struct {
	Status       string `json:"status"`
	CursorBefore uint64 `json:"cursorBefore"`
	CursorAfter  uint64 `json:"cursorAfter"`
	QueueBefore  int    `json:"queueBefore"`
	QueueAfter   int    `json:"queueAfter"`
	Sent         int    `json:"sent"`
	Received     int    `json:"received"`
	Summary      string `json:"summary"`
	ErrorReason  string `json:"errorReason,omitempty"`
	CompletedAt  int64  `json:"completedAt,omitempty"`
}
type ManagedPairingView struct {
	Code               string `json:"code"`
	State              string `json:"state"`
	ExpiresAt          int64  `json:"expiresAt"`
	RequestFingerprint string `json:"requestFingerprint,omitempty"`
}
type RelayProbeResult struct {
	OK       bool   `json:"ok"`
	Category string `json:"category"`
	Message  string `json:"message"`
}
type RelaySwitchResult struct {
	TransportMode string `json:"transportMode"`
	RelayURL      string `json:"relayURL"`
	Queue         int    `json:"queue"`
	PeerToken     string `json:"peerToken,omitempty"`
}
type DevicesStatus struct {
	Role                  string                `json:"role"`
	TransportMode         string                `json:"transportMode"`
	ManagedRelayAvailable bool                  `json:"managedRelayAvailable"`
	ManagedRelayURL       string                `json:"managedRelayURL,omitempty"`
	RelayIsLocal          bool                  `json:"relayIsLocal"`
	LocalRelayDir         string                `json:"localRelayDir,omitempty"`
	LastSyncAt            int64                 `json:"lastSyncAt,omitempty"`
	ExchangeStatusText    string                `json:"exchangeStatusText,omitempty"`
	ManagedPairing        *ManagedPairingView   `json:"managedPairing,omitempty"`
	LANStatus             *LANTransportStatus   `json:"lanStatus,omitempty"`
	AnswerPrepared        bool                  `json:"answerPrepared"`
	SessionID             string                `json:"sessionID"`
	State                 string                `json:"state"`
	Fingerprint           string                `json:"fingerprint"`
	RequestFingerprint    string                `json:"requestFingerprint"`
	DeviceID              string                `json:"deviceID"`
	Peers                 []DevicePeer          `json:"peers"`
	Queue                 int                   `json:"queue"`
	Pending               int                   `json:"pending"`
	Cursor                uint64                `json:"cursor"`
	Generation            int64                 `json:"generation"`
	Enabled               bool                  `json:"enabled"`
	Paused                bool                  `json:"paused"`
	Conflicts             []DeviceConflict      `json:"conflicts"`
	CanRevoke             bool                  `json:"canRevoke"`
	RelayURL              string                `json:"relayURL"`
	LastRun               *DeviceExchangeResult `json:"lastRun,omitempty"`
}

// Every secret field stays behind the Go boundary in an authenticated container.
type deviceConfig struct {
	Format                     string
	Version                    int
	Role                       string
	TransportMode              string
	LocalRelayDir              string
	LastSyncAt                 int64
	PendingPairingCode         string
	ID                         [16]byte
	WrappedKey                 []byte
	Fingerprint                [32]byte
	Initial                    []byte
	Request                    []byte
	Membership                 []byte
	Seed, Exchange, Controller []byte
	Confirmed                  *replicastore.ExchangeContext
	RelayURL, Token, CAPEM     string
	NextToken                  string
	Local                      bool
	LANHost                    bool
	LANHostIP                  string
}
type deviceWorkspace struct {
	authID          string
	closing         bool
	dir             string
	config          deviceConfig
	revision        [32]byte
	meta            *cryptov2.Session
	store           *replicastore.Store
	session         *syncsession.Session
	local           *cryptov2.Session
	localVault      *Vault
	localHash       [32]byte
	enabled, paused bool
	request         []byte
	answer          []byte
	adminCancel     context.CancelFunc
	reconnect       *deviceReconnect
	managedPairing  *ManagedPairingView
	lanHost         *lansync.Host
	lanInvitation   *LANInvitationView
	lastRun         *DeviceExchangeResult
}

func (d *deviceWorkspace) close() {
	d.lastRun = nil
	d.managedPairing = nil
	d.lanInvitation = nil
	if d.lanHost != nil {
		d.lanHost.Close()
		d.lanHost = nil
	}
	if d.reconnect != nil {
		clear(d.reconnect.point.Wire)
		d.reconnect = nil
	}
	if d.adminCancel != nil {
		d.adminCancel()
	}
	if d.session != nil {
		d.session.Close()
	}
	if d.store != nil {
		d.store.Close()
	}
	d.meta.Close()
	d.local.Close()
	wipeVault(d.localVault)
	clear(d.config.Seed)
	clear(d.config.Exchange)
	clear(d.config.Controller)
	if d.config.Confirmed != nil {
		clear(d.config.Confirmed.EpochKey)
		clear(d.config.Confirmed.Checkpoint)
	}
	d.config.Token = ""
	d.config.NextToken = ""
	clear(d.request)
	clear(d.answer)
	d.answer = nil
}
func (a *App) deviceDirLocked() string {
	if a.v2Session == nil {
		return ""
	}
	return filepath.Join(filepath.Dir(a.v2Session.path), "v3-workspace")
}
func (a *App) deviceWorkspaceExistsLocked() bool {
	p := a.deviceDirLocked()
	if p == "" {
		return false
	}
	_, e := os.Lstat(p)
	return !errors.Is(e, os.ErrNotExist)
}
func (a *App) deviceAuthLocked(password, code string) error {
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return err
	}
	data, err := readV2File(a.v2Session.path)
	if err != nil {
		return err
	}
	if sha256.Sum256(data) != a.v2Session.digest {
		return ErrVaultSessionChanged
	}
	plain, err := a.v2Session.engine.Decrypt(password, data)
	if err != nil {
		return err
	}
	defer clear(plain)
	return a.authenticateRecoveryPayload(plain, code)
}
func (d *deviceWorkspace) save() error {
	plain, err := json.Marshal(d.config)
	if err != nil {
		return err
	}
	defer clear(plain)
	sealed, err := d.meta.Encrypt(plain)
	if err != nil {
		return err
	}
	path := filepath.Join(d.dir, "workspace.v2.enc")
	check := func() error {
		prior, e := readOptionalV2Revision(path)
		if e != nil {
			return e
		}
		if revisionOf(prior).digest != d.revision {
			return ErrVaultSessionChanged
		}
		return nil
	}
	write := writeFileAtomicChecked
	if d.revision == [32]byte{} {
		write = writeFileAtomicNoReplaceChecked
	}
	if err = write(path, sealed, check); err != nil {
		return err
	}
	d.revision = sha256.Sum256(sealed)
	return nil
}
func (a *App) GetDevicesStatus() (DevicesStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return DevicesStatus{}, err
	}
	s := DevicesStatus{State: "local-v2", Peers: []DevicePeer{}, Conflicts: []DeviceConflict{}}
	managedOrigin, _, managedOK := configuredManagedRelay()
	s.ManagedRelayAvailable = managedOK
	if managedOK {
		s.ManagedRelayURL = managedOrigin
	}
	s.Role = a.vault.DeviceSetupRole
	s.TransportMode = effectiveTransportMode(a.vault.DeviceTransportMode, "", managedOK)
	s.LocalRelayDir = a.vault.DeviceLocalRelayDir
	if len(a.vault.DeviceInvitation) > 0 {
		inv, err := parseDeviceInvitation(a.vault.DeviceInvitation)
		if err != nil {
			return s, err
		}
		s.Fingerprint = inv.Fingerprint
	}
	d := a.devices
	if d == nil {
		if a.deviceWorkspaceExistsLocked() {
			s.State = "closed"
		}
		if s.TransportMode == "lan" || a.lanJoin != nil {
			s.LANStatus = a.lanStatusLocked()
		}
		return s, nil
	}
	c := &d.config
	s.SessionID = d.authID
	s.State = c.Role
	s.Role = c.Role
	s.TransportMode = effectiveTransportMode(c.TransportMode, c.RelayURL, managedOK)
	s.Fingerprint = hex.EncodeToString(c.Fingerprint[:])
	s.Enabled = d.enabled
	s.Paused = d.paused
	s.RelayURL = c.RelayURL
	s.LastSyncAt = c.LastSyncAt
	if c.LocalRelayDir != "" {
		s.LocalRelayDir = c.LocalRelayDir
	}
	if s.TransportMode == "private" {
		if c.RelayURL != "" {
			s.RelayIsLocal = isLocalRelayHost(c.RelayURL)
		} else {
			s.RelayIsLocal = true
		}
	}
	if d.managedPairing != nil {
		copyPairing := *d.managedPairing
		s.ManagedPairing = &copyPairing
	} else if c.PendingPairingCode != "" {
		s.ManagedPairing = &ManagedPairingView{Code: c.PendingPairingCode, State: "requested"}
	}
	if s.TransportMode == "lan" || a.lanJoin != nil || d.lanHost != nil || c.LANHost {
		s.LANStatus = a.lanStatusLocked()
	}
	if c.Local {
		s.State = "local-v2-copy"
		return s, nil
	}
	if len(d.request) > 0 {
		h := sha256.Sum256(d.request)
		s.RequestFingerprint = hex.EncodeToString(h[:])
	}
	if len(c.Membership) > 0 {
		m, err := syncpair.VerifySignedMembership(c.Membership, c.Fingerprint)
		if err != nil {
			return s, err
		}
		for _, p := range m.Header.Members {
			s.Peers = append(s.Peers, DevicePeer{hex.EncodeToString(p.DeviceID[:]), p.DeviceID == m.Header.OwnerID})
		}
		s.CanRevoke = c.Role == "owner" && len(m.Header.Members) == 2
		s.AnswerPrepared = c.Role == "owner" && len(d.answer) > 0 && len(m.Header.Members) == 2
	}
	if c.Confirmed != nil {
		v, err := d.store.ReadExchange(context.Background(), *c.Confirmed)
		if err != nil {
			return s, err
		}
		s.State = "ready"
		if v.State.Disconnected {
			s.State = "disconnected"
		} else if d.closing {
			s.State = "disconnect-pending"
		} else if v.State.Removal != nil {
			s.State = "removal-pending"
		}
		s.Generation = v.Generation
		s.Cursor = v.State.Cursor
		s.Pending = len(v.Pending)
		s.DeviceID = hex.EncodeToString(c.Confirmed.Binding.DeviceID[:])
		s.ExchangeStatusText = formatExchangeStatusText(s.State, s.Enabled, s.Paused, len(v.Pending))
		if d.lastRun != nil {
			copyRun := *d.lastRun
			s.LastRun = &copyRun
		}
		for _, e := range v.State.Journal {
			if e.Sequence > v.State.SentSequence {
				s.Queue++
			}
		}
		for _, r := range v.Snapshot {
			if len(r.Versions) > 1 {
				conflict := DeviceConflict{RecordID: r.ID}
				for _, v := range r.Versions {
					item := DeviceVersion{ID: v.ID, Deleted: v.Action == syncmerge.Delete}
					if !item.Deleted {
						var acc Account
						if json.Unmarshal(v.Data, &acc) != nil {
							return s, ErrVaultMigrationMismatch
						}
						item.Title = acc.Title
						item.Login = acc.Login
					}
					conflict.Versions = append(conflict.Versions, item)
				}
				s.Conflicts = append(s.Conflicts, conflict)
			}
		}
	}
	return s, nil
}
func (a *App) PrepareV3Devices(password, code string) (DeviceMigrationPreview, error) {
	a.mu.Lock()
	err := a.deviceAuthLocked(password, code)
	if err == nil && a.deviceWorkspaceExistsLocked() {
		err = ErrVaultV2TargetExists
	}
	a.mu.Unlock()
	if err != nil {
		return DeviceMigrationPreview{}, err
	}
	c, err := a.prepareV3Migration(context.Background())
	if err != nil {
		return DeviceMigrationPreview{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err = a.deviceAuthLocked(password, code); err != nil {
		cleanupDeviceCandidate(c)
		return DeviceMigrationPreview{}, err
	}
	token, err := newChallengeToken()
	if err != nil {
		cleanupDeviceCandidate(c)
		return DeviceMigrationPreview{}, err
	}
	if a.deviceMigration != nil {
		cleanupDeviceCandidate(a.deviceMigration.candidate)
	}
	a.deviceMigration = &deviceMigrationChallenge{c, token, time.Now().Add(challengeLifetime)}
	return DeviceMigrationPreview{token, len(a.vault.Accounts), hex.EncodeToString(c.sourceSHA256[:])}, nil
}
func (a *App) CancelV3DevicesPreparation(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deviceMigration != nil && challengeMatches(a.deviceMigration.token, token) {
		cleanupDeviceCandidate(a.deviceMigration.candidate)
		a.deviceMigration = nil
	}
}
func (a *App) ConfirmV3Devices(token, password, code string) error {
	a.mu.Lock()
	p := a.deviceMigration
	if p == nil || !challengeValid(p.token, p.expires, token) {
		a.mu.Unlock()
		return ErrVaultActivationDenied
	}
	if err := a.deviceAuthLocked(password, code); err != nil {
		a.mu.Unlock()
		return err
	}
	a.mu.Unlock()
	if err := a.activateV3Copy(context.Background(), p.candidate); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deviceMigration != p {
		_ = os.Remove(filepath.Join(p.candidate.profile, v3MarkerFile))
		return ErrVaultSessionChanged
	}
	if err := a.deviceAuthLocked(password, code); err != nil {
		_ = os.Remove(filepath.Join(p.candidate.profile, v3MarkerFile))
		return err
	}
	dir := a.deviceDirLocked()
	if err := os.Mkdir(dir, 0700); err != nil {
		_ = os.Remove(filepath.Join(p.candidate.profile, v3MarkerFile))
		return err
	}
	var retErr error
	committed := false
	defer func() {
		if !committed && !errors.Is(retErr, errVaultCommitUncertain) {
			_ = os.RemoveAll(dir)
			_ = os.Remove(filepath.Join(p.candidate.profile, v3MarkerFile))
		}
	}()
	if retErr = secureStorageDirectory(dir); retErr != nil {
		return retErr
	}
	for _, name := range []string{"replica.sqlite", v3MarkerFile, v3SourceFile} {
		data, err := readV2File(filepath.Join(p.candidate.profile, name))
		if err != nil {
			retErr = err
			return err
		}
		if err = writeFileAtomicNoReplaceChecked(filepath.Join(dir, name), data, func() error { return nil }); err != nil {
			retErr = err
			return err
		}
	}
	initial, fp, keys, err := syncpair.NewSpace()
	if err != nil {
		retErr = err
		return err
	}
	defer keys.Close()
	seed, exchange, controller := keys.PrivateBytes()
	defer clear(seed)
	defer clear(exchange)
	defer clear(controller)
	d := &deviceWorkspace{dir: dir, meta: a.v2Session.crypto, config: deviceConfig{Version: 1, Role: "owner", TransportMode: a.vault.DeviceTransportMode, LocalRelayDir: a.vault.DeviceLocalRelayDir, ID: p.candidate.id, WrappedKey: p.candidate.wrappedKey, Fingerprint: fp, Initial: initial, Membership: initial, Seed: seed, Exchange: exchange, Controller: controller}}
	// Use a separately owned crypto session after authenticating the new metadata.
	if retErr = d.save(); retErr != nil {
		return retErr
	}
	committed = true
	a.deviceMigration = nil
	cleanupDeviceCandidate(p.candidate)
	return a.openDevicesLocked(password)
}
func (a *App) OpenV3Devices(password, code string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		return err
	}
	return a.openDevicesLocked(password)
}
func (a *App) openDevicesLocked(password string) error {
	if a.devices != nil {
		a.devices.close()
		a.devices = nil
	}
	dir := a.deviceDirLocked()
	if err := reconcileV3RecoveryJournal(filepath.Dir(dir)); err != nil {
		return err
	}
	if _, err := passwordChangeDirectoryInfo(dir); err != nil {
		return err
	}
	data, err := readV2File(filepath.Join(dir, "workspace.v2.enc"))
	if err != nil {
		return err
	}
	session, plain, err := a.v2Session.engine.Unlock(password, data)
	if err != nil {
		return err
	}
	defer clear(plain)
	d := &deviceWorkspace{dir: dir, meta: session, revision: sha256.Sum256(data)}
	d.authID, err = newChallengeToken()
	if err != nil {
		session.Close()
		return err
	}
	failed := true
	defer func() {
		if failed {
			d.close()
		}
	}()
	if json.Unmarshal(plain, &d.config) != nil || d.config.Version != 1 || (d.config.Role != "owner" && d.config.Role != "recipient") {
		return ErrVaultSelectionAmbiguous
	}
	if d.config.Local {
		localData, e := readV2File(filepath.Join(dir, "local.v2.enc"))
		if e != nil {
			return e
		}
		var payload []byte
		d.local, payload, err = a.v2Session.engine.Unlock(password, localData)
		defer clear(payload)
		if err != nil {
			return err
		}
		if json.Unmarshal(payload, &d.localVault) != nil || d.localVault == nil {
			return ErrVaultV2Corrupt
		}
		d.localHash = sha256.Sum256(localData)
	} else if d.config.ID != [16]byte{} {
		key, e := a.v2Session.crypto.OpenReplicaKey(d.config.ID, d.config.WrappedKey)
		if e != nil {
			return e
		}
		defer clear(key[:])
		name := "replica.sqlite"
		if d.config.Confirmed != nil {
			name = "exchange.sqlite"
		}
		d.store, err = replicastore.Open(context.Background(), filepath.Join(dir, name), key)
		if err != nil {
			return err
		}
		if d.store.Identity() != d.config.ID {
			return replicastore.ErrAuthentication
		}
		if d.config.Confirmed != nil {
			if err = d.recoverRemoval(); err != nil {
				return err
			}
			if err = d.initializeExchange(); err != nil {
				return err
			}
			if err = d.restoreSession(); err != nil && !errors.Is(err, replicastore.ErrExchangeDisconnected) {
				return err
			}
		}
	}
	if d.config.Role == "recipient" && d.config.Confirmed == nil {
		profile, e := openV3PairingProfile(filepath.Join(dir, "pairing"), a.v2Session.engine)
		if e != nil {
			return e
		}
		state, _, e := profile.read(password)
		if e != nil {
			return e
		}
		defer state.wipe()
		if state.Pending != nil {
			d.request = append([]byte{}, state.Pending.Request...)
		}
	}
	if d.config.Role == "owner" {
		d.request = bytes.Clone(d.config.Request)
		profile, e := openV3PairingProfile(filepath.Join(dir, "pairing"), a.v2Session.engine)
		if e == nil {
			state, _, readErr := profile.read(password)
			if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
				if d.config.Confirmed == nil {
					return readErr
				}
			} else if readErr == nil {
				if state.OwnerAccepted != nil {
					if d.config.Confirmed == nil {
						d.config.Membership = bytes.Clone(state.OwnerAccepted.Membership)
					}
					if bytes.Equal(d.config.Membership, state.OwnerAccepted.Membership) {
						d.answer = bytes.Clone(state.IssuedAnswer)
					}
				}
				state.wipe()
			}
		} else if !errors.Is(e, os.ErrNotExist) && d.config.Confirmed == nil {
			return e
		}
	}
	a.devices = d
	failed = false
	return a.refreshDeviceAccountsLocked()
}

func (d *deviceWorkspace) initializeExchange() error {
	d.config.Confirmed.ValidateData = validateDeviceAccount
	v, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil {
		return err
	}
	if v.State != nil {
		return nil
	}
	return d.store.CommitExchange(context.Background(), *d.config.Confirmed, v.Generation, nil, 0, 0)
}
func (d *deviceWorkspace) relayClient() (*syncrelay.Client, error) {
	var pool *x509.CertPool
	if d.config.CAPEM != "" {
		// Pin exclusively to the operator-supplied CA instead of merging system roots.
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(d.config.CAPEM)) {
			return nil, errors.New("Не удалось прочитать сертификат доверия TLS")
		}
	} else {
		var err error
		pool, err = x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	return syncrelay.NewClient(d.config.RelayURL, d.config.Token, &http.Client{Transport: t, Timeout: 15 * time.Second})
}
func (d *deviceWorkspace) restoreSession() error {
	c, e := d.relayClient()
	if e != nil {
		return e
	}
	next, e := syncsession.NewStoredSession(context.Background(), d.store, *d.config.Confirmed, c)
	if e == nil {
		if d.session != nil {
			d.session.Close()
		}
		d.session = next
		d.authID, e = newChallengeToken()
		d.enabled = false
		d.paused = false
	}
	return e
}
func (d *deviceWorkspace) records(ctx context.Context) ([]syncmerge.Record, error) {
	if d.store == nil {
		return nil, nil
	}
	if d.config.Confirmed != nil {
		v, e := d.store.ReadExchange(ctx, *d.config.Confirmed)
		return v.Snapshot, e
	}
	v, e := d.store.Read(ctx)
	return v.Records, e
}
func (d *deviceWorkspace) accounts(ctx context.Context) ([]Account, error) {
	if d.config.Local {
		return append([]Account{}, d.localVault.Accounts...), nil
	}
	records, err := d.records(ctx)
	if err != nil {
		return nil, err
	}
	out := []Account{}
	for _, r := range records {
		if len(r.Versions) != 1 || r.Versions[0].Action == syncmerge.Delete {
			continue
		}
		var acc Account
		if json.Unmarshal(r.Versions[0].Data, &acc) != nil {
			return nil, ErrVaultMigrationMismatch
		}
		recordID := deviceRecordID(acc.ID)
		if d.config.Confirmed != nil && hex.EncodeToString(recordID[:]) != r.ID {
			return nil, ErrVaultMigrationMismatch
		}
		out = append(out, acc)
		if d.config.Confirmed != nil {
			out[len(out)-1].SyncVersion = r.Versions[0].ID
		}
	}
	slices.SortFunc(out, func(a, b Account) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}
func deviceRecordID(id string) [16]byte {
	h := sha256.Sum256(append([]byte("PasswordSaver/ui-record/v1:"), []byte(id)...))
	var out [16]byte
	copy(out[:], h[:16])
	return out
}
func (a *App) refreshDeviceAccountsLocked() error {
	accounts, err := a.devices.accounts(context.Background())
	if err == nil {
		clear(a.vault.Accounts)
		a.vault.Accounts = accounts
	}
	return err
}
func (a *App) updateDeviceVaultLocked(change func(*Vault)) error {
	d := a.devices
	copy := cloneVault(a.vault)
	defer wipeVault(copy)
	change(copy)
	if copy.TwoFAEnabled != a.vault.TwoFAEnabled || copy.TwoFASecret != a.vault.TwoFASecret {
		return errDeviceRekey
	}
	if d.config.Local {
		data, err := json.Marshal(copy)
		if err != nil {
			return err
		}
		defer clear(data)
		encrypted, err := d.local.Encrypt(data)
		if err != nil {
			return err
		}
		path := filepath.Join(d.dir, "local.v2.enc")
		guard := func() error {
			old, e := readV2File(path)
			if e != nil {
				return e
			}
			if sha256.Sum256(old) != d.localHash {
				return ErrVaultSessionChanged
			}
			return nil
		}
		previous, err := readV2File(path)
		if err != nil {
			return err
		}
		if err = guard(); err != nil {
			a.logoutLocked()
			return err
		}
		if err = writeFileAtomicChecked(path+".bak", previous, guard); err != nil {
			return err
		}
		err = writeFileAtomicChecked(path, encrypted, guard)
		if err != nil {
			if errors.Is(err, errVaultCommitUncertain) || errors.Is(err, ErrVaultSessionChanged) {
				a.logoutLocked()
			}
			return err
		}
		d.localHash = sha256.Sum256(encrypted)
		wipeVault(d.localVault)
		d.localVault = cloneVault(copy)
		return a.refreshDeviceAccountsLocked()
	}
	if d.config.Confirmed == nil {
		return errors.New("Сначала завершите подключение и настройку реле; исходный v2 сохранён")
	}
	old := map[string]Account{}
	for _, acc := range a.vault.Accounts {
		old[acc.ID] = acc
	}
	for _, acc := range copy.Accounts {
		if prior, ok := old[acc.ID]; !ok || !accountsEqual(prior, acc) {
			if ok {
				return errors.New("Правка v3 требует показанной версии")
			}
			acc.SyncVersion = ""
			data, e := json.Marshal(acc)
			if e != nil {
				return e
			}
			defer clear(data)
			if err := d.queue(acc.ID, "", data, false, nil); err != nil {
				return err
			}
			return a.refreshDeviceAccountsLocked()
		}
		delete(old, acc.ID)
	}
	if len(old) > 0 {
		return errors.New("Удаление v3 требует показанной версии")
	}
	return nil
}

func deviceWorkspaceOnDisk(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, "v3-workspace"))
	return !errors.Is(err, os.ErrNotExist)
}
func (d *deviceWorkspace) queue(accountID, record string, data []byte, deleted bool, parents []string) error {
	if d.config.Confirmed == nil {
		return replicastore.ErrExchangeMode
	}
	id := deviceRecordID(accountID)
	if record != "" {
		b, e := hex.DecodeString(record)
		if e != nil || len(b) != 16 {
			return ErrVaultMigrationMismatch
		}
		copy(id[:], b)
	}
	op := syncwire.LocalOperation{RecordID: id, Action: syncmerge.Put, Data: data}
	if deleted {
		op.Action = syncmerge.Delete
	}
	for _, parent := range parents {
		b, e := hex.DecodeString(parent)
		if e != nil || len(b) != 32 {
			return ErrVaultMigrationMismatch
		}
		var p [32]byte
		copy(p[:], b)
		op.Parents = append(op.Parents, p)
	}
	command, err := newChallengeToken()
	if err != nil {
		return err
	}
	signer := ed25519.NewKeyFromSeed(d.config.Seed)
	defer clear(signer)
	_, err = syncsession.QueueLocal(context.Background(), d.store, *d.config.Confirmed, signer, command, op)
	return err
}
func (a *App) ResolveV3Conflict(record, version string, generation int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	d := a.devices
	if d == nil || d.config.Confirmed == nil || d.store == nil {
		return errDeviceWorkspaceClosed
	}
	view, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil {
		return err
	}
	if view.Generation != generation {
		return errors.New("Конфликт изменился: обновите экран")
	}
	for _, r := range view.Snapshot {
		if r.ID == record && len(r.Versions) > 1 {
			parents := []string{}
			for _, p := range r.Versions {
				parents = append(parents, p.ID)
			}
			for _, v := range r.Versions {
				if v.ID == version {
					if err = d.queue("", record, v.Data, v.Action == syncmerge.Delete, parents); err != nil {
						return err
					}
					return a.refreshDeviceAccountsLocked()
				}
			}
		}
	}
	return errors.New("Конфликт изменился: обновите экран и выберите вариант снова")
}
func (a *App) SetV3ExchangeEnabled(sessionID string, enabled bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	d := a.devices
	if d != nil && (!challengeMatches(d.authID, sessionID) || d.closing) {
		return syncsession.ErrSessionChanged
	}
	if d == nil || d.session == nil {
		return errDeviceWorkspaceClosed
	}
	d.enabled = enabled
	d.session.SetAccess(enabled, true)
	return nil
}
func (a *App) PauseV3Exchange(sessionID string, paused bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	d := a.devices
	if d != nil && !challengeMatches(d.authID, sessionID) {
		return syncsession.ErrSessionChanged
	}
	if d == nil {
		return errDeviceWorkspaceClosed
	}
	cancelledAdmin := false
	if paused && d.adminCancel != nil {
		d.adminCancel()
		cancelledAdmin = true
	}
	if d.session == nil {
		if cancelledAdmin {
			return nil
		}
		return errDeviceWorkspaceClosed
	}
	d.paused = paused
	d.session.SetPaused(paused)
	return nil
}
func (a *App) RunV3Exchange(sessionID string) error {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return err
	}
	d := a.devices
	if d != nil && !challengeMatches(d.authID, sessionID) {
		a.mu.Unlock()
		return syncsession.ErrSessionChanged
	}
	if d == nil || d.session == nil {
		a.mu.Unlock()
		return errDeviceWorkspaceClosed
	}
	var beforeCursor uint64
	var beforeQueue int
	if d.config.Confirmed != nil && d.store != nil {
		if beforeView, readErr := d.store.ReadExchange(context.Background(), *d.config.Confirmed); readErr == nil && beforeView.State != nil {
			beforeCursor = beforeView.State.Cursor
			for _, e := range beforeView.State.Journal {
				if e.Sequence > beforeView.State.SentSequence {
					beforeQueue++
				}
			}
		}
	}
	s := d.session
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := s.RunOnce(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() || d.session != s || !challengeMatches(d.authID, sessionID) {
		return errors.Join(err, ErrVaultSessionClosed)
	}
	afterCursor, afterQueue := beforeCursor, beforeQueue
	if d.config.Confirmed != nil && d.store != nil {
		if afterView, readErr := d.store.ReadExchange(context.Background(), *d.config.Confirmed); readErr == nil && afterView.State != nil {
			afterCursor = afterView.State.Cursor
			afterQueue = 0
			for _, e := range afterView.State.Journal {
				if e.Sequence > afterView.State.SentSequence {
					afterQueue++
				}
			}
		}
	}
	sent := 0
	if beforeQueue > afterQueue {
		sent = beforeQueue - afterQueue
	}
	received := 0
	if afterCursor > beforeCursor {
		received = int(afterCursor - beforeCursor)
	}
	nowUnix := time.Now().Unix()
	result := &DeviceExchangeResult{
		CursorBefore: beforeCursor,
		CursorAfter:  afterCursor,
		QueueBefore:  beforeQueue,
		QueueAfter:   afterQueue,
		Sent:         sent,
		Received:     received,
		CompletedAt:  nowUnix,
	}
	switch {
	case err == nil:
		result.Status = "ok"
		result.Summary = fmt.Sprintf("Успешно: отправлено %d, получено до курсора %d, в очереди %d.", sent, afterCursor, afterQueue)
		d.config.LastSyncAt = nowUnix
		_ = d.save()
	case errors.Is(err, syncrelay.ErrQuotaExceeded):
		result.Status = "quota"
		result.Summary = fmt.Sprintf("Квота реле заполнена: чтение до курсора %d, в очереди %d.", afterCursor, afterQueue)
		result.ErrorReason = "Квота активного журнала реле заполнена (4096 конвертов / 4 МиБ)."
	default:
		result.Status = "error"
		result.Summary = fmt.Sprintf("Запуск не завершён: курсор %d, в очереди %d.", afterCursor, afterQueue)
		result.ErrorReason = classifyRelayErrorMessage(err)
	}
	d.lastRun = result
	return errors.Join(err, a.refreshDeviceAccountsLocked())
}
func (a *App) DisconnectV3Exchange(sessionID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	d := a.devices
	if d != nil && !challengeMatches(d.authID, sessionID) {
		return syncsession.ErrSessionChanged
	}
	if d != nil && d.adminCancel != nil {
		d.adminCancel()
	}
	if d == nil || d.session == nil {
		return errDeviceWorkspaceClosed
	}
	view, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil {
		return err
	}
	if len(view.Pending) > 0 {
		return errors.New("Сначала получите недостающие зависимости через явный обмен")
	}
	if view.State.Removal != nil {
		return errors.New("Сначала завершите сохранённый отзыв устройства")
	}
	for _, r := range view.Snapshot {
		if len(r.Versions) > 1 {
			return errors.New("Сначала разрешите конфликты; отключение не должно лишить вас пути к экспорту")
		}
	}
	d.enabled = false
	d.paused = false
	d.closing = true
	d.lastRun = nil
	return d.session.Disconnect(context.Background())
}

// File dialogs run without a.mu. The caller must recheck the owning workspace
// after the dialog returns; a lock/navigation may have cancelled the action.
var deviceOpenFile = func(ctx context.Context) (string, error) {
	return wailsruntime.OpenFileDialog(ctx, wailsruntime.OpenDialogOptions{Title: "Открыть файл подключения PasswordSaver", Filters: []wailsruntime.FileFilter{{DisplayName: "Приглашение или подписанный файл PasswordSaver", Pattern: "*.json;*.cbor"}}})
}
var deviceSaveFile = func(ctx context.Context, name string) (string, error) {
	return wailsruntime.SaveFileDialog(ctx, wailsruntime.SaveDialogOptions{Title: "Сохранить проверенный файл", DefaultFilename: name})
}

func readDeviceFile(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("Файл слишком большой")
	}
	return b, e
}

// Keep imports intentionally explicit: no Wails method returns a private key,
// raw snapshot, relay credential or arbitrary filesystem read capability.
