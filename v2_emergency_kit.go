package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
)

const (
	paperKeyIDDomain  = "PasswordSaver/paper-key-id/v1\x00"
	sharesKitIDDomain = "PasswordSaver/shares-kit-id/v1\x00"
)

// RecoveryReadiness exposes only non-secret recovery posture flags, counts,
// and actionable recommendations for an unlocked vault.
type RecoveryReadiness struct {
	V2Active               bool     `json:"v2Active"`
	V3Blocked              bool     `json:"v3Blocked"`
	V3RecoveryConfigured   bool     `json:"v3RecoveryConfigured,omitempty"`
	RecoveryKeyConfigured  bool     `json:"recoveryKeyConfigured"`
	AuthRecoveryConfigured bool     `json:"authRecoveryConfigured"`
	AuthRecoveryLabel      string   `json:"authRecoveryLabel,omitempty"`
	AuthRecoveryAvailable  bool     `json:"authRecoveryAvailable"`
	TwoFAEnabled           bool     `json:"twoFAEnabled"`
	TwoFABackupTotal       int      `json:"twoFABackupTotal"`
	TwoFABackupRemaining   int      `json:"twoFABackupRemaining"`
	MasterHintConfigured   bool     `json:"masterHintConfigured"`
	BackupPresent          bool     `json:"backupPresent"`
	Level                  string   `json:"level"`
	Score                  int      `json:"score"`
	Recommendations        []string `json:"recommendations"`
}

// PaperKeyKit is returned once when issuing a single 256-bit Paper Key (PSRK1)
// together with its locally generated QR code PNG data URL.
type PaperKeyKit struct {
	Key         string `json:"key"`
	KeyID       string `json:"keyID"`
	QRCode      string `json:"qrCode"`
	CreatedAt   string `json:"createdAt"`
	VaultFormat string `json:"vaultFormat"`
}

// RecoveryShareCard pairs one 2-of-3 Shamir share with its individual QR code.
type RecoveryShareCard struct {
	Index  int    `json:"index"`
	Total  int    `json:"total"`
	Share  string `json:"share"`
	QRCode string `json:"qrCode"`
}

// RecoverySharesKit is returned once when issuing 2-of-3 Shamir shares with QR codes.
type RecoverySharesKit struct {
	Shares      []RecoveryShareCard `json:"shares"`
	KitID       string              `json:"kitID"`
	CreatedAt   string              `json:"createdAt"`
	VaultFormat string              `json:"vaultFormat"`
}

func formatShortKitID(domain string, parts ...string) string {
	h := sha256.New()
	h.Write([]byte(domain))
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	sum := h.Sum(nil)
	var out [8]byte
	for i := 0; i < 8; i++ {
		out[i] = twoFABackupCodeAlphabet[sum[i]&0x1f]
	}
	return string(out[:4]) + "-" + string(out[4:])
}

func encodeRecoveryQRDataURL(content string) (string, error) {
	png, err := qrcode.Encode(content, qrcode.Medium, 256)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}

// GetRecoveryReadiness inspects the unlocked vault's non-secret recovery
// posture without touching disk keys or exposing any sensitive material.
func (a *App) GetRecoveryReadiness() (RecoveryReadiness, error) {
	var (
		readiness RecoveryReadiness
		v2Active  bool
		v3Blocked bool
	)

	a.mu.RLock()
	if a.isLockedLocked() || a.vault == nil {
		a.mu.RUnlock()
		return RecoveryReadiness{}, errors.New("хранилище заблокировано")
	}
	v3Blocked = a.deviceWorkspaceExistsLocked()
	readiness.TwoFAEnabled = a.vault.TwoFAEnabled
	readiness.TwoFABackupTotal = len(a.vault.TwoFABackupCodes)
	for _, c := range a.vault.TwoFABackupCodes {
		if !c.Used {
			readiness.TwoFABackupRemaining++
		}
	}
	if a.v2Session != nil {
		v2Active = true
		session := a.v2Session
		session.mu.Lock()
		if !session.closed && session.crypto != nil {
			readiness.RecoveryKeyConfigured = session.crypto.HasRecoveryKey()
			readiness.AuthRecoveryConfigured = session.crypto.HasAuthRecovery()
		}
		session.mu.Unlock()
	}
	a.mu.RUnlock()

	readiness.V2Active = v2Active
	readiness.V3Blocked = v3Blocked

	storage := storageLocationStatus()
	readiness.BackupPresent = storage.BackupPresent
	if storage.State == "ready" {
		if rec, exists, err := readMasterHintRecord(storage.Path); err == nil && exists && strings.TrimSpace(rec.Text) != "" {
			readiness.MasterHintConfigured = true
		}
		if v3Blocked && readiness.RecoveryKeyConfigured {
			readiness.V3RecoveryConfigured = a.inspectV3WorkspaceRecoveryConfigured(storage.Path)
		}
	}

	authStatus := a.GetAuthRecoveryStatus()
	readiness.AuthRecoveryAvailable = authStatus.Available && authStatus.PRFApiReady
	readiness.AuthRecoveryConfigured = authStatus.Configured
	if authStatus.Configured {
		readiness.AuthRecoveryLabel = authStatus.Label
	} else {
		readiness.AuthRecoveryLabel = ""
	}

	readiness.Score, readiness.Level, readiness.Recommendations = evaluateRecoveryReadiness(readiness)
	return readiness, nil
}

func evaluateRecoveryReadiness(r RecoveryReadiness) (int, string, []string) {
	recs := make([]string, 0, 5)
	if !r.V2Active {
		recs = append(recs, "Перейдите на формат хранилища v2, чтобы включить ключ восстановления, доли Шамира и аутентификатор WebAuthn PRF.")
		return 10, "low", recs
	}
	if r.V3Blocked {
		score := 0
		switch {
		case r.V3RecoveryConfigured && r.AuthRecoveryConfigured:
			score += 70
		case r.V3RecoveryConfigured:
			score += 60
			if r.AuthRecoveryAvailable {
				recs = append(recs, "Подключите дополнительный аутентификатор (Windows Hello / FIDO2), чтобы иметь резервный способ входа и восстановления без ввода бумажного ключа.")
			}
		case r.AuthRecoveryConfigured:
			score += 45
			recs = append(recs, "Выпустите бумажный ключ v3 (Paper Key + QR) или три доли (2 из 3) на случай потери или переустановки этого компьютера.")
		default:
			recs = append(recs, "Настройте бумажный ключ v3 (Paper Key + QR), три доли (2 из 3) или аутентификатор Windows Hello / FIDO2, чтобы не потерять доступ к синхронизированному хранилищу.")
		}
		if r.TwoFAEnabled {
			switch {
			case r.TwoFABackupRemaining >= 2:
				score += 20
			case r.TwoFABackupRemaining == 1:
				score += 10
				recs = append(recs, "Остался только 1 резервный код 2FA.")
			default:
				recs = append(recs, "Включена 2FA, но нет резервных кодов 2FA.")
			}
		} else {
			score += 15
		}
		if r.BackupPresent {
			score += 15
		} else {
			recs = append(recs, "Создайте внешнюю зашифрованную резервную копию в разделе «Устройства» на случай поломки диска.")
		}
		if score > 100 {
			score = 100
		}
		level := "low"
		switch {
		case !r.V3RecoveryConfigured && !r.AuthRecoveryConfigured:
			level = "low"
		case r.TwoFAEnabled && r.TwoFABackupRemaining == 0:
			level = "medium"
		case score >= 80:
			level = "high"
		default:
			level = "medium"
		}
		return score, level, recs
	}

	score := 0
	switch {
	case r.RecoveryKeyConfigured && r.AuthRecoveryConfigured:
		score += 70
	case r.RecoveryKeyConfigured:
		score += 50
		if r.AuthRecoveryAvailable && !r.V3Blocked {
			recs = append(recs, "Подключите дополнительный аутентификатор (Windows Hello / FIDO2), чтобы иметь резервный способ восстановления без ввода бумажного ключа.")
		}
	case r.AuthRecoveryConfigured:
		score += 45
		if !r.V3Blocked {
			recs = append(recs, "Выпустите бумажный ключ (Paper Key) или три доли (2 из 3) на случай потери или переустановки этого компьютера.")
		}
	default:
		if !r.V3Blocked {
			recs = append(recs, "Настройте способ восстановления мастер-пароля: бумажный ключ (Paper Key), три доли (2 из 3) или аутентификатор Windows Hello / FIDO2.")
		}
	}

	if r.TwoFAEnabled {
		switch {
		case r.TwoFABackupRemaining >= 2:
			score += 20
		case r.TwoFABackupRemaining == 1:
			score += 10
			if !r.V3Blocked {
				recs = append(recs, "Остался только 1 резервный код 2FA — перевыпустите комплект из 8 кодов в разделе «Безопасность».")
			}
		default:
			if !r.V3Blocked {
				recs = append(recs, "Включена 2FA, но нет действующих резервных кодов. Выпустите 8 одноразовых кодов, чтобы не потерять доступ при утрате телефона.")
			}
		}
	} else {
		score += 10
		if !r.V3Blocked {
			recs = append(recs, "Включите двухфакторную аутентификацию (TOTP) с резервными кодами для защиты от компрометации пароля.")
		}
	}

	if r.BackupPresent {
		score += 10
	} else {
		recs = append(recs, "Создайте внешнюю зашифрованную резервную копию в разделе «Хранилище» на случай поломки диска.")
	}

	level := "low"
	switch {
	case !r.RecoveryKeyConfigured && !r.AuthRecoveryConfigured:
		level = "low"
	case r.TwoFAEnabled && r.TwoFABackupRemaining == 0:
		level = "medium"
	case score >= 80:
		level = "high"
	case score >= 45:
		level = "medium"
	default:
		level = "low"
	}

	return score, level, recs
}

// CreatePaperKeyKit issues a single 256-bit recovery key (PSRK1) and returns
// it once along with a locally generated QR code PNG data URL for printing an
// offline Emergency Recovery Sheet. Plaintext key material is never saved to disk.
func (a *App) CreatePaperKeyKit(password, code string) (*PaperKeyKit, error) {
	key, _, err := a.manageRecoveryKey(password, code, "", recoveryKeyCreate)
	if err != nil {
		return nil, err
	}
	qr, err := encodeRecoveryQRDataURL(key)
	if err != nil {
		return nil, err
	}
	return &PaperKeyKit{
		Key:         key,
		KeyID:       formatShortKitID(paperKeyIDDomain, key),
		QRCode:      qr,
		CreatedAt:   time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		VaultFormat: "v2 (AES-256-GCM / Argon2id)",
	}, nil
}

// CreateRecoverySharesKit issues 2-of-3 Shamir shares (PSRS1) and returns each
// share once paired with its own QR code PNG data URL for separate printing.
func (a *App) CreateRecoverySharesKit(password, code string) (*RecoverySharesKit, error) {
	_, shares, err := a.manageRecoveryKey(password, code, "", recoveryKeyCreateShares)
	if err != nil {
		return nil, err
	}
	cards := make([]RecoveryShareCard, 0, len(shares))
	for i, share := range shares {
		qr, err := encodeRecoveryQRDataURL(share)
		if err != nil {
			clear(shares)
			return nil, err
		}
		cards = append(cards, RecoveryShareCard{
			Index:  i + 1,
			Total:  len(shares),
			Share:  share,
			QRCode: qr,
		})
	}
	return &RecoverySharesKit{
		Shares:      cards,
		KitID:       formatShortKitID(sharesKitIDDomain, shares...),
		CreatedAt:   time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		VaultFormat: "v2 (AES-256-GCM / Argon2id)",
	}, nil
}
