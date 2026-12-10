package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
	"password-saver/internal/syncpair"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncsession"
)

// Build-time configuration for the managed HTTPS relay. In normal builds these
// stay empty until a real HTTPS server has been deployed and verified; setting
// them via -ldflags "-X main.managedRelayURL=https://..." activates the
// "Через сервер PasswordSaver" option cleanly without code edits.
var (
	managedRelayURL         = ""
	managedRelayCAPEMBase64 = ""
)

var deviceOpenRelayDirectory = func(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", ErrVaultDataLocation
	}
	return wailsruntime.OpenDirectoryDialog(ctx, wailsruntime.OpenDialogOptions{
		Title:                "Выберите папку частного реле PasswordSaver",
		CanCreateDirectories: false,
	})
}

func configuredManagedRelay() (origin string, caPEM string, ok bool) {
	rawURL := strings.TrimSpace(managedRelayURL)
	if rawURL == "" {
		return "", "", false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", false
	}
	origin = u.Scheme + "://" + u.Host
	if rawCA := strings.TrimSpace(managedRelayCAPEMBase64); rawCA != "" {
		decoded, err := base64.StdEncoding.DecodeString(rawCA)
		if err != nil || len(decoded) == 0 || len(decoded) > 64<<10 {
			return "", "", false
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(decoded) {
			return "", "", false
		}
		caPEM = string(decoded)
	}
	return origin, caPEM, true
}

func effectiveTransportMode(savedMode, relayURL string, managedAvailable bool) string {
	switch savedMode {
	case "lan":
		return "lan"
	case "managed":
		if managedAvailable || relayURL != "" {
			return "managed"
		}
		return "private"
	case "private":
		return "private"
	}
	if relayURL != "" {
		return "private"
	}
	if managedAvailable {
		return "managed"
	}
	return "private"
}

func formatExchangeStatusText(state string, enabled, paused bool, pending int) string {
	switch state {
	case "ready":
		if paused {
			return "Приостановлен"
		}
		if pending > 0 {
			return "Ожидает недостающие зависимости"
		}
		if enabled {
			return "Обмен разрешён в этой сессии"
		}
		return "Готов к обмену (выключен до согласия)"
	case "disconnected":
		return "Обмен отключён (локальная очередь сохранена)"
	case "disconnect-pending":
		return "Требуется завершить отключение"
	case "removal-pending":
		return "Ожидает завершения отзыва устройства"
	default:
		return "Не настроен"
	}
}

func buildRelayHTTPClient(caPEM string, timeout time.Duration) (*http.Client, error) {
	var pool *x509.CertPool
	if strings.TrimSpace(caPEM) != "" {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, errors.New("tls: invalid CA certificate PEM")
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
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{Transport: t, Timeout: timeout}, nil
}

func classifyRelayError(err error) (category, message string) {
	if err == nil {
		return "ok", "Подключение к HTTPS-реле проверено: TLS и токен доступа приняты. Записи не отправлялись."
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "relay url must be an https origin"):
		return "invalid-url", "Неверный адрес реле: укажите корректный HTTPS-адрес без пути и параметров (например, https://192.168.1.10:8443)."
	case strings.Contains(lower, "invalid relay bearer token"):
		return "unauthorized", "Неверный формат токена доступа: проверьте 43-символьный токен устройства из файла реле."
	case errors.Is(err, syncrelay.ErrUnauthorized) || strings.Contains(lower, "http status 401") || strings.Contains(lower, "unauthorized"):
		return "unauthorized", "Доступ отклонён (401): сервер не принял токен этого устройства. Проверьте выдачу прав (grant) и токен."
	case isTLSError(err, lower):
		return "tls-error", "Ошибка TLS: сертификат сервера не прошёл проверку. Проверьте доверенный сертификат CA и совпадение имени/IP сервера."
	case isNetworkError(err, lower):
		return "unreachable", "Сервер недоступен: не удалось установить соединение. Проверьте, запущено ли реле, адрес, порт и брандмауэр."
	case errors.Is(err, syncrelay.ErrQuotaExceeded):
		return "relay-error", "Квота активного журнала реле заполнена (4096 конвертов / 4 МиБ)."
	default:
		return "relay-error", "Реле вернуло ошибку. Проверьте адрес, доступ и состояние сервера."
	}
}

func classifyRelayErrorMessage(err error) string {
	_, msg := classifyRelayError(err)
	return msg
}

func isTLSError(err error, lower string) bool {
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	var ci x509.CertificateInvalidError
	var rh tls.RecordHeaderError
	if errors.As(err, &ua) || errors.As(err, &he) || errors.As(err, &ci) || errors.As(err, &rh) {
		return true
	}
	return strings.Contains(lower, "x509:") || strings.Contains(lower, "tls:") || strings.Contains(lower, "certificate")
}

func isNetworkError(err error, lower string) bool {
	var netErr net.Error
	var opErr *net.OpError
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) || errors.As(err, &opErr) {
		return true
	}
	for _, needle := range []string{"connection refused", "connection reset", "no such host", "dial tcp", "unexpected eof", "eof", "timeout", "broken pipe", "network"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isLocalRelayHost(origin string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		var localIP net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			localIP = v.IP
		case *net.IPAddr:
			localIP = v.IP
		}
		if localIP != nil && localIP.Equal(ip) {
			return true
		}
	}
	return false
}

func validateRelayDirectory(path, vaultDir string) error {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	if cleaned == "" || !filepath.IsAbs(cleaned) {
		return ErrVaultDataLocation
	}
	if strings.HasPrefix(filepath.ToSlash(cleaned), "//") {
		return errors.New("Папка реле должна находиться на локальном диске этого компьютера")
	}
	if err := checkExistingPathComponents(cleaned); err != nil {
		return err
	}
	info, err := os.Lstat(cleaned)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrVaultStorageUnsafe
	}
	if vaultDir != "" && sameStoragePath(cleaned, vaultDir) {
		return errors.New("Выберите отдельную папку реле, не совпадающую с папкой хранилища паролей")
	}
	// Never accept an arbitrary general folder: require at least one verified
	// private-relay artifact (relay.sqlite or tls.crt) as a regular non-symlink file.
	for _, marker := range []string{"relay.sqlite", "tls.crt"} {
		candidate := filepath.Join(cleaned, marker)
		st, statErr := os.Lstat(candidate)
		if statErr == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
			return nil
		}
	}
	return errors.New("В выбранной папке не найдены файлы частного реле (relay.sqlite или tls.crt). Выберите фактическую папку реле")
}

// SelectV3TransportMode persists the chosen sync mode before a workspace is
// confirmed. Once confirmed, SwitchV3TransportMode performs verified rebinding.
func (a *App) SelectV3TransportMode(mode string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	if mode != "private" && mode != "managed" && mode != "lan" {
		return errors.New("Неизвестный способ синхронизации")
	}
	if mode == "managed" {
		if _, _, ok := configuredManagedRelay(); !ok {
			return errors.New("Режим «Через сервер PasswordSaver» не включён в этой сборке")
		}
	}
	if a.devices != nil && a.devices.config.Confirmed != nil {
		return errors.New("Для уже подключённого устройства используйте переключение способа синхронизации с проверкой доступа")
	}
	if a.devices != nil {
		a.devices.config.TransportMode = mode
		if err := a.devices.save(); err != nil {
			return err
		}
		if a.vault != nil {
			a.vault.DeviceTransportMode = mode
		}
		return nil
	}
	return a.updateVault(func(v *Vault) { v.DeviceTransportMode = mode })
}

// ProbeV3RelayConnection runs an explicit read-only GET /v1/envelopes?after=0&limit=1
// check without saving settings or sending any records. When origin/token/caPEM are
// empty on a confirmed workspace, it probes the saved relay credentials.
func (a *App) ProbeV3RelayConnection(origin, token, caPEM string) (RelayProbeResult, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return RelayProbeResult{}, err
	}
	d := a.devices
	useSaved := strings.TrimSpace(origin) == "" && strings.TrimSpace(token) == "" && strings.TrimSpace(caPEM) == ""
	if useSaved {
		if d == nil || d.config.Confirmed == nil || d.config.Local {
			a.mu.Unlock()
			return RelayProbeResult{OK: false, Category: "invalid-url", Message: "Реле ещё не настроено."}, nil
		}
		origin, token, caPEM = d.config.RelayURL, d.config.Token, d.config.CAPEM
	}
	a.mu.Unlock()

	if len(origin) > 2048 || len(token) > 64 || len(caPEM) > 64<<10 {
		return RelayProbeResult{OK: false, Category: "invalid-url", Message: "Слишком длинные параметры подключения."}, nil
	}
	httpClient, err := buildRelayHTTPClient(caPEM, 10*time.Second)
	if err != nil {
		cat, msg := classifyRelayError(err)
		return RelayProbeResult{OK: false, Category: cat, Message: msg}, nil
	}
	client, err := syncrelay.NewClient(strings.TrimSpace(origin), strings.TrimSpace(token), httpClient)
	if err != nil {
		cat, msg := classifyRelayError(err)
		return RelayProbeResult{OK: false, Category: cat, Message: msg}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _, pullErr := client.Pull(ctx, 0, 1)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.isLockedLocked() || (d != nil && a.devices != d) {
		return RelayProbeResult{}, ErrVaultSessionClosed
	}
	cat, msg := classifyRelayError(pullErr)
	return RelayProbeResult{OK: pullErr == nil, Category: cat, Message: msg}, nil
}

// SelectV3RelayFolder lets the user choose and validate the actual local private-relay
// directory via a native Go directory dialog (supports spaces and Cyrillic paths).
func (a *App) SelectV3RelayFolder() (string, error) {
	a.mu.Lock()
	session, err := a.replicaKeySessionLocked()
	if err != nil {
		a.mu.Unlock()
		return "", err
	}
	d := a.devices
	ctx := a.ctx
	vaultDir := filepath.Dir(a.v2Session.path)
	a.mu.Unlock()

	chosen, err := deviceOpenRelayDirectory(ctx)
	if err != nil || chosen == "" {
		return "", err
	}
	cleaned := filepath.Clean(chosen)
	if err := validateRelayDirectory(cleaned, vaultDir); err != nil {
		return "", err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	current, err := a.replicaKeySessionLocked()
	if err != nil || current != session || a.devices != d {
		return "", ErrVaultSessionClosed
	}
	if d != nil {
		d.config.LocalRelayDir = cleaned
		if err := d.save(); err != nil {
			return "", err
		}
	}
	if err := a.updateVault(func(v *Vault) { v.DeviceLocalRelayDir = cleaned }); err != nil {
		return "", err
	}
	return cleaned, nil
}

// OpenV3RelayFolder opens ONLY the previously validated local relay folder stored
// in Go configuration. Remote relays and unset folders are refused fail-closed.
func (a *App) OpenV3RelayFolder() error {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return err
	}
	vaultDir := filepath.Dir(a.v2Session.path)
	dir := a.vault.DeviceLocalRelayDir
	relayURL := ""
	transportMode := a.vault.DeviceTransportMode
	if a.devices != nil {
		if a.devices.config.LocalRelayDir != "" {
			dir = a.devices.config.LocalRelayDir
		}
		relayURL = a.devices.config.RelayURL
		if a.devices.config.TransportMode != "" {
			transportMode = a.devices.config.TransportMode
		}
	}
	a.mu.Unlock()

	if transportMode == "managed" {
		return errors.New("Для сервера PasswordSaver локальная папка реле не используется")
	}
	if transportMode == "lan" {
		return errors.New("Для обмена по локальной сети отдельная папка частного реле не требуется")
	}
	if relayURL != "" && !isLocalRelayHost(relayURL) {
		return errors.New("Файлы удалённого сервера находятся на компьютере администратора")
	}
	if strings.TrimSpace(dir) == "" {
		return errors.New("Папка локального реле ещё не выбрана. Нажмите «Выбрать папку реле»")
	}
	if err := validateRelayDirectory(dir, vaultDir); err != nil {
		return err
	}
	return storageFolderOpener(dir)
}

// SwitchV3TransportMode safely transitions a confirmed workspace to a new relay
// origin or transport mode ("managed" <-> "private" or private A -> private B).
// The new relay and access credentials are verified BEFORE mutating SQLite or
// workspace.v2.enc. On any error or cancellation, local records, the unsent
// queue, SentSequence, and previous confirmed state remain intact.
func (a *App) SwitchV3TransportMode(password, code, targetMode, origin, token, caPEM string) (RelaySwitchResult, error) {
	if targetMode != "private" && targetMode != "managed" {
		return RelaySwitchResult{}, errors.New("Неизвестный способ синхронизации")
	}
	a.mu.Lock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		a.mu.Unlock()
		return RelaySwitchResult{}, err
	}
	d := a.devices
	if d == nil || d.config.Confirmed == nil || d.config.Local {
		a.mu.Unlock()
		return RelaySwitchResult{}, errDeviceWorkspaceClosed
	}
	if d.adminCancel != nil {
		a.mu.Unlock()
		return RelaySwitchResult{}, syncsession.ErrRunInProgress
	}
	view, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil {
		a.mu.Unlock()
		return RelaySwitchResult{}, err
	}
	if view.State == nil {
		a.mu.Unlock()
		return RelaySwitchResult{}, errDeviceWorkspaceClosed
	}
	if view.State.Removal != nil {
		a.mu.Unlock()
		return RelaySwitchResult{}, errors.New("Сначала завершите сохранённый отзыв устройства")
	}
	if len(view.Pending) > 0 {
		a.mu.Unlock()
		return RelaySwitchResult{}, errors.New("Сначала получите недостающие зависимости на прежнем сервере")
	}
	for _, r := range view.Snapshot {
		if len(r.Versions) > 1 {
			a.mu.Unlock()
			return RelaySwitchResult{}, errors.New("Сначала разрешите конфликты перед сменой способа синхронизации")
		}
	}

	oldGen := view.Generation
	oldBinding := d.config.Confirmed.Binding
	oldCursor := view.State.Cursor
	oldMode := d.config.TransportMode
	oldURL := d.config.RelayURL
	oldToken := d.config.Token
	oldCAPEM := d.config.CAPEM
	oldLocalDir := d.config.LocalRelayDir
	oldLANHost := d.config.LANHost
	role := d.config.Role
	membershipBytes := append([]byte{}, d.config.Membership...)
	fp := d.config.Fingerprint
	seedCopy := append([]byte{}, d.config.Seed...)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	d.adminCancel = cancel
	a.mu.Unlock()

	defer func() {
		clear(seedCopy)
		cancel()
		a.mu.Lock()
		if a.devices == d {
			d.adminCancel = nil
		}
		a.mu.Unlock()
	}()

	var (
		newOrigin string
		newToken  string
		newCAPEM  string
		peerToken string
	)

	if targetMode == "managed" {
		mOrigin, mCA, ok := configuredManagedRelay()
		if !ok {
			return RelaySwitchResult{}, errors.New("Режим «Через сервер PasswordSaver» не включён в этой сборке")
		}
		newOrigin = mOrigin
		newCAPEM = mCA
		if role == "owner" {
			httpClient, err := buildRelayHTTPClient(mCA, 15*time.Second)
			if err != nil {
				return RelaySwitchResult{}, err
			}
			mc, err := syncrelay.NewManagedClient(mOrigin, httpClient)
			if err != nil {
				return RelaySwitchResult{}, err
			}
			m, err := syncpair.VerifySignedMembership(membershipBytes, fp)
			if err != nil {
				return RelaySwitchResult{}, err
			}
			ownerKey := ed25519.NewKeyFromSeed(seedCopy)
			defer clear(ownerKey)
			peerID := ""
			for _, member := range m.Header.Members {
				if member.DeviceID != m.Header.OwnerID {
					peerID = hex.EncodeToString(member.DeviceID[:])
				}
			}
			prov, err := mc.ProvisionSpace(ctx, hex.EncodeToString(m.Header.SpaceID[:]), hex.EncodeToString(m.Header.OwnerID[:]), peerID, ownerKey, time.Now())
			if err != nil {
				return RelaySwitchResult{}, err
			}
			newToken = prov.OwnerToken
			peerToken = prov.PeerToken
		} else {
			newToken = strings.TrimSpace(token)
			if newToken == "" {
				return RelaySwitchResult{}, errors.New("Введите токен доступа для второго устройства, полученный на основном ПК при переключении")
			}
		}
	} else {
		newOrigin = strings.TrimSpace(origin)
		newToken = strings.TrimSpace(token)
		newCAPEM = caPEM
	}

	if len(newOrigin) > 2048 || len(newToken) > 64 || len(newCAPEM) > 64<<10 {
		return RelaySwitchResult{}, errors.New("Слишком длинные настройки доступа")
	}

	// Verify TLS + access on the NEW relay BEFORE mutating SQLite or workspace config.
	probeHTTP, err := buildRelayHTTPClient(newCAPEM, 10*time.Second)
	if err != nil {
		return RelaySwitchResult{}, err
	}
	probeClient, err := syncrelay.NewClient(newOrigin, newToken, probeHTTP)
	if err != nil {
		return RelaySwitchResult{}, err
	}
	newOrigin = probeClient.Origin()
	if _, _, err := probeClient.Pull(ctx, 0, 1); err != nil {
		return RelaySwitchResult{}, err
	}

	// Re-acquire lock and verify session/generation did not change during network probe.
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() || d.config.Confirmed == nil || d.config.Local {
		return RelaySwitchResult{}, ErrVaultSessionClosed
	}

	newBinding := oldBinding
	newBinding.RelayURL = newOrigin
	if newBinding != oldBinding {
		if err := d.store.RebindRelay(context.Background(), oldBinding, newBinding, oldGen, 0); err != nil {
			return RelaySwitchResult{}, err
		}
	}

	d.config.TransportMode = targetMode
	d.config.RelayURL = newOrigin
	d.config.Token = newToken
	d.config.CAPEM = newCAPEM
	d.config.LANHost = false
	if targetMode == "managed" || !isLocalRelayHost(newOrigin) {
		d.config.LocalRelayDir = ""
	}
	d.config.Confirmed.Binding.RelayURL = newOrigin

	if err := d.save(); err != nil {
		// Roll back SQLite binding & previous config if save failed cleanly.
		if !errors.Is(err, errVaultCommitUncertain) {
			if newBinding != oldBinding {
				_ = d.store.RebindRelay(context.Background(), newBinding, oldBinding, oldGen+1, oldCursor)
			}
			d.config.TransportMode = oldMode
			d.config.RelayURL = oldURL
			d.config.Token = oldToken
			d.config.CAPEM = oldCAPEM
			d.config.LocalRelayDir = oldLocalDir
			d.config.LANHost = oldLANHost
			d.config.Confirmed.Binding.RelayURL = oldBinding.RelayURL
		} else {
			a.logoutLocked()
		}
		return RelaySwitchResult{}, err
	}
	if d.lanHost != nil {
		d.lanHost.Close()
		d.lanHost = nil
		d.lanInvitation = nil
	}

	if d.session != nil {
		d.session.Close()
		d.session = nil
	}
	d.enabled = false
	d.paused = false
	d.lastRun = nil
	if d.reconnect != nil {
		clear(d.reconnect.point.Wire)
		d.reconnect = nil
	}
	afterView, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil {
		return RelaySwitchResult{}, err
	}
	if !afterView.State.Disconnected {
		if err := d.restoreSession(); err != nil {
			return RelaySwitchResult{}, err
		}
	} else {
		nextID, idErr := newChallengeToken()
		if idErr != nil {
			return RelaySwitchResult{}, idErr
		}
		d.authID = nextID
	}
	queue := 0
	for _, entry := range afterView.State.Journal {
		if entry.Sequence > afterView.State.SentSequence {
			queue++
		}
	}
	return RelaySwitchResult{
		TransportMode: targetMode,
		RelayURL:      newOrigin,
		Queue:         queue,
		PeerToken:     peerToken,
	}, nil
}
