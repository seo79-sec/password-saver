package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pquerna/otp/totp"
	"password-saver/crypto"
)

const (
	masterHintFile        = "vault.hint.json"
	masterHintFormat      = "passwordsaver-master-hint"
	masterHintVersion     = 1
	maxMasterHintRunes    = 160
	maxMasterHintFileSize = 2048
)

var (
	errMasterHintEmpty           = errors.New("Введите текст подсказки или выберите предложенную фразу")
	errMasterHintTooLong         = errors.New("Подсказка к мастер-паролю не должна превышать 160 символов")
	errMasterHintInvalidChars    = errors.New("Подсказка содержит недопустимые управляющие символы")
	errMasterHintRevealsPassword = errors.New("Подсказка для экрана входа не должна содержать слова, начало, окончание, последовательности цифр или фрагменты мастер-пароля")
	errMasterHintUnknownTheme    = errors.New("Неизвестная тема подсказки")
	errMasterHintInvalidAction   = errors.New("Неизвестное действие для подсказки")
	errMasterHintLocked            = errors.New("Разблокируйте хранилище для управления подсказкой к мастер-паролю")
	errMasterHintSetDuringRecovery = errors.New("Добавление подсказки в мастере восстановления запрещено; настройте её после повторного входа с новым мастер-паролем")
)

type MasterPasswordHintTheme struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type MasterPasswordHintStatus struct {
	Configured bool   `json:"configured"`
	Mode       string `json:"mode"` // "none" | "login-visible"
	Text       string `json:"text,omitempty"`
	UpdatedAt  int64  `json:"updatedAt,omitempty"`
}

// masterHintRecord is the non-secret per-profile record stored in vault.hint.json
// ONLY when the user explicitly opts in to showing a neutral hint on the login screen.
// It never contains the master password, hashes, lengths, statistics, or any
// password-derived values.
type masterHintRecord struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Mode      string `json:"mode"`
	Text      string `json:"text"`
	UpdatedAt int64  `json:"updatedAt"`
}

var masterHintThemes = []MasterPasswordHintTheme{
	{ID: "random", Label: "Случайный нейтральный образ"},
	{ID: "nature", Label: "Природа и пейзаж"},
	{ID: "travel", Label: "Путешествия и места"},
	{ID: "home", Label: "Дом и повседневные вещи"},
	{ID: "books", Label: "Книги, музыка и образы"},
	{ID: "memory", Label: "Личная ассоциация"},
}

var masterHintCatalog = map[string][]string{
	"nature": {
		"Сосновый берег после утреннего дождя",
		"Тихая тропа вдоль горного ручья",
		"Северный ветер над осенним озером",
		"Теплое солнце на мшистом валуне",
		"Запах хвои в прохладных сумерках",
		"Лунная дорожка на спокойной воде",
		"Первый снег на ветках старой ели",
		"Туманное поле перед рассветом",
	},
	"travel": {
		"Билет на утренний поезд у окна",
		"Старый маяк на каменистом мысе",
		"Каменный мост через тихую реку",
		"Фонарь на тихой площади старого города",
		"Компас в кармане дорожной куртки",
		"Узкая улочка, ведущая к причалу",
		"Закат на смотровой площадке над бухтой",
		"Звук трамвая на повороте бульвара",
	},
	"home": {
		"Теплая кружка чая на деревянном столе",
		"Старые настенные часы в тихой комнате",
		"Свет настольной лампы зимним вечером",
		"Ключ на крючке у входной двери",
		"Запах свежего хлеба субботним утром",
		"Плед на кресле возле книжной полки",
		"Капли дождя на стекле веранды",
		"Блокнот с закладкой на краю стола",
	},
	"books": {
		"Закладка в середине любимого романа",
		"Тихая мелодия фортепиано из соседней комнаты",
		"Потертый корешок старого атласа",
		"Сцена из фильма, которую помнишь наизусть",
		"Письмо в бумажном конверте без марки",
		"Мел на школьной доске после урока",
		"Виниловая пластинка на неторопливом обороте",
		"Фраза на первой странице старой книги",
	},
	"memory": {
		"Место, где прошло самое спокойное лето",
		"Первая вещь, которую видишь по дороге домой",
		"Привычный маршрут прогулки в выходной день",
		"Любимое время года и связанный с ним образ",
		"Памятный сувенир с самой дальней поездки",
		"Название улицы из детских воспоминаний",
		"Подарок, который хранится много лет",
		"Момент, с которого начался важный этап",
	},
}

// ListMasterPasswordHintThemes returns the curated local themes for mnemonic generation.
func (a *App) ListMasterPasswordHintThemes() []MasterPasswordHintTheme {
	out := make([]MasterPasswordHintTheme, len(masterHintThemes))
	copy(out, masterHintThemes)
	return out
}

// GenerateMasterPasswordHint generates a neutral mnemonic phrase locally using
// crypto/rand from the requested theme (or a random neutral theme). It NEVER
// accepts or inspects the master password or anything derived from it.
func (a *App) GenerateMasterPasswordHint(theme string) (string, error) {
	theme = strings.ToLower(strings.TrimSpace(theme))
	if theme == "" || theme == "random" {
		all := make([]string, 0, 40)
		for _, t := range masterHintThemes {
			if phrases, ok := masterHintCatalog[t.ID]; ok {
				all = append(all, phrases...)
			}
		}
		return pickCryptoRandomPhrase(all)
	}
	phrases, ok := masterHintCatalog[theme]
	if !ok {
		return "", errMasterHintUnknownTheme
	}
	return pickCryptoRandomPhrase(phrases)
}

func pickCryptoRandomPhrase(phrases []string) (string, error) {
	if len(phrases) == 0 {
		return "", errMasterHintUnknownTheme
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(phrases))))
	if err != nil {
		return "", err
	}
	return phrases[n.Int64()], nil
}

// sanitizeMasterHintText normalizes user-supplied hint text into bounded single-line
// plain text. Control characters and bidirectional overrides are rejected.
func sanitizeMasterHintText(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errMasterHintInvalidChars
	}
	var b strings.Builder
	b.Grow(len(raw))
	lastSpace := true
	for _, r := range raw {
		if isDisallowedHintRune(r) {
			return "", errMasterHintInvalidChars
		}
		if unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return "", errMasterHintEmpty
	}
	if utf8.RuneCountInString(cleaned) > maxMasterHintRunes {
		return "", errMasterHintTooLong
	}
	return cleaned, nil
}

func isDisallowedHintRune(r rune) bool {
	if r == '\n' || r == '\r' || r == '\t' {
		return false
	}
	if unicode.IsControl(r) {
		return true
	}
	// Reject BiDi control characters to prevent visual spoofing on the login screen.
	if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F {
		return true
	}
	return false
}

// hintRevealsPassword performs an in-memory safety check while the password is
// already held for create/change/auth. Nothing derived from the password is
// ever written to disk, returned to the caller, or logged.
func hintRevealsPassword(hint, password string) bool {
	if password == "" || hint == "" {
		return false
	}
	normHint := strings.ToLower(hint)
	normPass := strings.ToLower(password)

	// 1. Direct containment of the full password.
	if strings.Contains(normHint, normPass) {
		return true
	}

	// 2. First 3 or last 3 runes of the password.
	passRunes := []rune(normPass)
	if len(passRunes) >= 3 {
		prefix := string(passRunes[:3])
		suffix := string(passRunes[len(passRunes)-3:])
		if strings.Contains(normHint, prefix) || strings.Contains(normHint, suffix) {
			return true
		}
	}

	// 3. Any letter word (>= 4 runes) or digit sequence (>= 3 digits) extracted from the password.
	for _, tok := range extractPasswordTokens(normPass) {
		if strings.Contains(normHint, tok) {
			return true
		}
	}

	// 4. Any sliding window of >= 4 contiguous non-space runes from the password.
	if len(passRunes) >= 4 {
		for i := 0; i <= len(passRunes)-4; i++ {
			seg := string(passRunes[i : i+4])
			if strings.TrimSpace(seg) == seg && strings.Contains(normHint, seg) {
				return true
			}
		}
	}
	return false
}

func extractPasswordTokens(normPass string) []string {
	var tokens []string
	var cur []rune
	var kind int // 0=none, 1=letter, 2=digit
	flush := func() {
		if kind == 1 && len(cur) >= 4 {
			tokens = append(tokens, string(cur))
		} else if kind == 2 && len(cur) >= 3 {
			tokens = append(tokens, string(cur))
		}
		cur = cur[:0]
		kind = 0
	}
	for _, r := range normPass {
		switch {
		case unicode.IsLetter(r):
			if kind != 1 {
				flush()
				kind = 1
			}
			cur = append(cur, r)
		case unicode.IsDigit(r):
			if kind != 2 {
				flush()
				kind = 2
			}
			cur = append(cur, r)
		default:
			flush()
		}
	}
	flush()
	return tokens
}

func masterHintPath(directory string) string {
	return filepath.Join(directory, masterHintFile)
}

func readMasterHintRecord(directory string) (masterHintRecord, bool, error) {
	path := masterHintPath(directory)
	data, err := readStorageFile(path, maxMasterHintFileSize)
	if errors.Is(err, os.ErrNotExist) {
		return masterHintRecord{}, false, nil
	}
	if err != nil {
		return masterHintRecord{}, false, err
	}
	var rec masterHintRecord
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return masterHintRecord{}, false, err
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return masterHintRecord{}, false, errors.New("trailing data in master hint file")
	}
	if rec.Format != masterHintFormat || rec.Version != masterHintVersion || rec.Mode != "login-visible" {
		return masterHintRecord{}, false, errors.New("invalid master hint record")
	}
	cleaned, err := sanitizeMasterHintText(rec.Text)
	if err != nil || cleaned != rec.Text {
		return masterHintRecord{}, false, errors.New("invalid master hint text")
	}
	return rec, true, nil
}

func writeMasterHintRecord(directory, cleanedText string) (masterHintRecord, error) {
	if err := checkExistingPathComponents(directory); err != nil {
		return masterHintRecord{}, err
	}
	rec := masterHintRecord{
		Format:    masterHintFormat,
		Version:   masterHintVersion,
		Mode:      "login-visible",
		Text:      cleanedText,
		UpdatedAt: time.Now().Unix(),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return masterHintRecord{}, err
	}
	if len(data) > maxMasterHintFileSize {
		return masterHintRecord{}, errMasterHintTooLong
	}
	path := masterHintPath(directory)
	if err := writeFileAtomic(path, data); err != nil {
		return masterHintRecord{}, fmt.Errorf("cannot write master password hint: %w", err)
	}
	if err := secureStorageFile(path); err != nil {
		return masterHintRecord{}, fmt.Errorf("cannot secure master password hint: %w", err)
	}
	return rec, nil
}

func removeMasterHintRecord(directory string) error {
	if err := checkExistingPathComponents(directory); err != nil {
		return err
	}
	path := masterHintPath(directory)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return ErrVaultStorageUnsafe
	}
	if reparse, err := storagePathIsReparsePoint(path); err != nil || reparse {
		return ErrVaultStorageUnsafe
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = syncDirectory(directory)
	return nil
}

// GetMasterPasswordHintStatus returns the active profile's hint status for unlocked Settings.
func (a *App) GetMasterPasswordHintStatus() (MasterPasswordHintStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.vault == nil || a.isLockedLocked() {
		return MasterPasswordHintStatus{}, errMasterHintLocked
	}
	dir, err := a.activeSessionDirectoryLocked()
	if err != nil {
		return MasterPasswordHintStatus{}, err
	}
	rec, ok, err := readMasterHintRecord(dir)
	if err != nil || !ok {
		return MasterPasswordHintStatus{Configured: false, Mode: "none"}, nil
	}
	return MasterPasswordHintStatus{
		Configured: true,
		Mode:       rec.Mode,
		Text:       rec.Text,
		UpdatedAt:  rec.UpdatedAt,
	}, nil
}

func (a *App) activeSessionDirectoryLocked() (string, error) {
	if a.v2Session != nil && !a.v2Session.closed && a.v2Session.path != "" {
		dir := filepath.Dir(a.v2Session.path)
		live, err := activeVaultStorageDirectory()
		if err != nil || !sameStoragePath(dir, live) {
			return "", ErrVaultSessionChanged
		}
		return dir, nil
	}
	if a.cm != nil {
		return activeVaultStorageDirectory()
	}
	return "", errMasterHintLocked
}

func (a *App) verifyMasterHintAuthLocked(currentPassword, totpCode string) (string, error) {
	if a.vault == nil || a.isLockedLocked() {
		return "", errMasterHintLocked
	}
	if a.idleTimeout > 0 && time.Since(a.lastActivity) >= a.idleTimeout {
		a.logoutLocked()
		return "", errMasterHintLocked
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return "", err
	}
	dir, err := a.activeSessionDirectoryLocked()
	if err != nil {
		return "", err
	}
	if a.v2Session != nil {
		data, err := readV2File(a.v2Session.path)
		if err != nil {
			return "", err
		}
		plain, err := a.v2Session.engine.Decrypt(currentPassword, data)
		if err != nil {
			return "", mapV2RecoveryError(err)
		}
		wipeBytes(plain)
	} else if a.cm != nil {
		checkCM, err := crypto.NewCryptoManager(currentPassword)
		if err != nil {
			return "", errors.New("неверный мастер-пароль")
		}
		defer checkCM.Wipe()
		v, err := loadVaultAtDirectory(checkCM, dir)
		if err != nil {
			return "", errors.New("неверный мастер-пароль")
		}
		wipeVault(v)
	} else {
		return "", errMasterHintLocked
	}
	if a.vault.TwoFAEnabled && !totp.Validate(totpCode, a.vault.TwoFASecret) {
		a.recordTOTPFailureLocked()
		return "", errors.New("неверный код 2FA")
	}
	a.totpFailures, a.totpBlockedUntil = 0, time.Time{}
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()
	return dir, nil
}

// SetMasterPasswordHint saves or updates a profile-bound neutral login-screen hint
// (when showOnLogin is true) or removes any saved login-screen hint when the user
// chooses separate personal storage (showOnLogin is false). Requires active
// unlocked authentication (current master password + TOTP if enabled).
func (a *App) SetMasterPasswordHint(currentPassword, totpCode, text string, showOnLogin bool) (MasterPasswordHintStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	dir, err := a.verifyMasterHintAuthLocked(currentPassword, totpCode)
	if err != nil {
		return MasterPasswordHintStatus{}, err
	}
	if !showOnLogin {
		// Separate personal memo mode: ensure nothing is displayed on the login screen.
		if err := removeMasterHintRecord(dir); err != nil {
			return MasterPasswordHintStatus{}, err
		}
		return MasterPasswordHintStatus{Configured: false, Mode: "none"}, nil
	}
	cleaned, err := sanitizeMasterHintText(text)
	if err != nil {
		return MasterPasswordHintStatus{}, err
	}
	if hintRevealsPassword(cleaned, currentPassword) {
		return MasterPasswordHintStatus{}, errMasterHintRevealsPassword
	}
	rec, err := writeMasterHintRecord(dir, cleaned)
	if err != nil {
		return MasterPasswordHintStatus{}, err
	}
	return MasterPasswordHintStatus{
		Configured: true,
		Mode:       rec.Mode,
		Text:       rec.Text,
		UpdatedAt:  rec.UpdatedAt,
	}, nil
}

// DeleteMasterPasswordHint removes the saved login-screen hint for the active
// profile after verifying current authentication (password + TOTP if enabled).
func (a *App) DeleteMasterPasswordHint(currentPassword, totpCode string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	dir, err := a.verifyMasterHintAuthLocked(currentPassword, totpCode)
	if err != nil {
		return err
	}
	return removeMasterHintRecord(dir)
}

func validateHintActionAndText(hintAction, hintText string, passwordsToGuard ...string) (action, cleaned string, err error) {
	action = strings.ToLower(strings.TrimSpace(hintAction))
	switch action {
	case "", "none", "delete", "separate":
		return action, "", nil
	case "set":
		cleaned, err = sanitizeMasterHintText(hintText)
		if err != nil {
			return "", "", err
		}
		hasGuard := false
		for _, pw := range passwordsToGuard {
			if pw == "" {
				continue
			}
			hasGuard = true
			if hintRevealsPassword(cleaned, pw) {
				return "", "", errMasterHintRevealsPassword
			}
		}
		if !hasGuard {
			return "", "", errMasterHintSetDuringRecovery
		}
		return "set", cleaned, nil
	default:
		return "", "", errMasterHintInvalidAction
	}
}

func validateRecoveryHintAction(hintAction string) (string, error) {
	action := strings.ToLower(strings.TrimSpace(hintAction))
	switch action {
	case "", "none", "delete", "separate":
		return action, nil
	case "set":
		return "", errMasterHintSetDuringRecovery
	default:
		return "", errMasterHintInvalidAction
	}
}

func applyMasterHintAction(directory, action, cleanedText string) error {
	switch action {
	case "set":
		_, err := writeMasterHintRecord(directory, cleanedText)
		return err
	case "delete", "separate":
		return removeMasterHintRecord(directory)
	default:
		return nil
	}
}

// CreateV2VaultWithHint initializes a new v2 vault and, only after the container,
// backup, and selector are verified on disk, applies the chosen hint mode.
func (a *App) CreateV2VaultWithHint(masterPassword, hintAction, hintText string) error {
	action, cleaned, err := validateHintActionAndText(hintAction, hintText, masterPassword)
	if err != nil {
		return err
	}
	if err := a.CreateV2Vault(masterPassword); err != nil {
		return err
	}
	if action == "set" {
		dir, err := activeVaultStorageDirectory()
		if err != nil {
			return err
		}
		if err := applyMasterHintAction(dir, action, cleaned); err != nil {
			return err
		}
	}
	return nil
}

// ChangeMasterPasswordWithHint changes the v2 master password and, only after
// primary and backup files are verified under the new password, applies the
// user's confirmed hint action ("delete", "separate", or "set").
func (a *App) ChangeMasterPasswordWithHint(currentPassword, newPassword, confirmation, totpCode, hintAction, hintText string) error {
	action, cleaned, err := validateHintActionAndText(hintAction, hintText, newPassword, currentPassword)
	if err != nil {
		return err
	}
	a.mu.Lock()
	dir, dirErr := a.activeSessionDirectoryLocked()
	a.mu.Unlock()
	if err := a.ChangeMasterPassword(currentPassword, newPassword, confirmation, totpCode); err != nil {
		return err
	}
	if dirErr != nil {
		dir, dirErr = activeVaultStorageDirectory()
	}
	if dirErr == nil && action != "" && action != "none" {
		_ = applyMasterHintAction(dir, action, cleaned)
	}
	return nil
}

// ConfirmRecoveryKeyResetWithHint completes a confirmed recovery-key password reset
// and, only after the new container is committed to disk, removes the stale
// login-screen hint when requested ("delete" or "separate"). Setting a new hint
// during recovery is disallowed so a reset password can never bypass plaintext
// hint checks; users may add a new hint after signing in with the new password.
func (a *App) ConfirmRecoveryKeyResetWithHint(token, hintAction, _ string) error {
	action, err := validateRecoveryHintAction(hintAction)
	if err != nil {
		return err
	}
	a.mu.Lock()
	dir := a.pendingRecoveryKey.disk.directory
	a.mu.Unlock()
	if err := a.ConfirmRecoveryKeyReset(token); err != nil {
		return err
	}
	if dir == "" {
		dir, _ = activeVaultStorageDirectory()
	}
	if dir != "" && action != "" && action != "none" {
		_ = applyMasterHintAction(dir, action, "")
	}
	return nil
}
