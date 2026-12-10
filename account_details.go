package main

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const (
	maxAccountURLRunes    = 512
	maxAccountNotesRunes  = 4000
	maxPasswordHistoryLen = 5
	minAccountTOTPBytes   = 10 // 80-bit minimum TOTP key length
)

// AccountInput carries validated record fields from the UI for creating or
// updating an account in either local v2 or synced v3 vaults.
type AccountInput struct {
	Title            string `json:"title"`
	Login            string `json:"login"`
	Password         string `json:"password"`
	URL              string `json:"url"`
	Notes            string `json:"notes"`
	Favorite         bool   `json:"favorite"`
	TOTPSecret       string `json:"totpSecret"`
	KeepExistingTOTP bool   `json:"keepExistingTOTP,omitempty"`
}

// AccountTOTPCode is a short-lived 6-digit TOTP code generated in Go for a
// stored account's 2FA secret.
type AccountTOTPCode struct {
	Code      string `json:"code"`
	Remaining int    `json:"remaining"`
	Period    int    `json:"period"`
}

func sanitizeAccountURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if !utf8.ValidString(trimmed) || utf8.RuneCountInString(trimmed) > maxAccountURLRunes {
		return "", errors.New("адрес сайта (URL) превышает 512 символов или содержит недопустимые данные")
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", errors.New("адрес сайта (URL) содержит недопустимые управляющие символы")
		}
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "://") || strings.Contains(lower, ":") {
		parsed, err := url.Parse(trimmed)
		if err == nil && parsed.Scheme != "" {
			switch strings.ToLower(parsed.Scheme) {
			case "http", "https":
				if parsed.Host == "" {
					return "", errors.New("укажите корректный адрес сайта (например, https://example.com)")
				}
			default:
				// Bare host:port like example.com:8443 parses with scheme="example.com" — distinguish from dangerous schemes.
				switch strings.ToLower(parsed.Scheme) {
				case "javascript", "data", "file", "vbscript", "blob", "about":
					return "", errors.New("недопустимая схема URL; поддерживаются только http:// и https://")
				}
				if strings.Contains(lower, "://") {
					return "", errors.New("недопустимая схема URL; поддерживаются только http:// и https://")
				}
			}
		}
	}
	return trimmed, nil
}

func sanitizeAccountNotes(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if !utf8.ValidString(raw) || utf8.RuneCountInString(raw) > maxAccountNotesRunes {
		return "", errors.New("заметки не должны превышать 4000 символов")
	}
	for _, r := range raw {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return "", errors.New("заметки содержат недопустимые управляющие символы")
		}
	}
	return strings.ReplaceAll(raw, "\r\n", "\n"), nil
}

func normalizeAccountTOTPSecret(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	secret := trimmed
	if strings.HasPrefix(strings.ToLower(trimmed), "otpauth://") {
		key, err := otp.NewKeyFromURL(trimmed)
		if err != nil {
			return "", errors.New("некорректная ссылка otpauth:// для TOTP")
		}
		if key.Type() != "totp" {
			return "", errors.New("поддерживаются только TOTP-секреты (otpauth://totp/...)")
		}
		secret = key.Secret()
	}
	var cleaned strings.Builder
	for i := 0; i < len(secret); i++ {
		c := secret[i]
		if c == ' ' || c == '-' || c == '\t' || c == '\r' || c == '\n' || c == '=' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		cleaned.WriteByte(c)
	}
	norm := cleaned.String()
	if norm == "" || len(norm) > 256 {
		return "", errors.New("некорректный секрет TOTP (ожидается ключ Base32 или ссылка otpauth://)")
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(norm)
	if err != nil || len(decoded) < minAccountTOTPBytes {
		clear(decoded)
		return "", errors.New("некорректный секрет TOTP (проверьте символы Base32 и длину ключа)")
	}
	clear(decoded)
	return norm, nil
}

func sanitizeAccountInput(in AccountInput) (AccountInput, error) {
	if strings.TrimSpace(in.Title) == "" || strings.TrimSpace(in.Login) == "" || in.Password == "" {
		return AccountInput{}, errors.New("заполните название, логин и пароль")
	}
	cleanURL, err := sanitizeAccountURL(in.URL)
	if err != nil {
		return AccountInput{}, err
	}
	cleanNotes, err := sanitizeAccountNotes(in.Notes)
	if err != nil {
		return AccountInput{}, err
	}
	cleanTOTP, err := normalizeAccountTOTPSecret(in.TOTPSecret)
	if err != nil {
		return AccountInput{}, err
	}
	in.URL = cleanURL
	in.Notes = cleanNotes
	in.TOTPSecret = cleanTOTP
	return in, nil
}

func appendPasswordHistory(existing []PasswordHistoryItem, previousPassword string, previousUpdatedAt int64) []PasswordHistoryItem {
	if previousPassword == "" {
		return append([]PasswordHistoryItem(nil), existing...)
	}
	out := make([]PasswordHistoryItem, 0, maxPasswordHistoryLen)
	if len(existing) == 0 || existing[0].Password != previousPassword {
		ts := previousUpdatedAt
		if ts <= 0 {
			ts = time.Now().Unix()
		}
		out = append(out, PasswordHistoryItem{Password: previousPassword, ChangedAt: ts})
	}
	for _, item := range existing {
		if len(out) >= maxPasswordHistoryLen {
			break
		}
		out = append(out, item)
	}
	return out
}

// AddAccountDetails creates a new account with optional URL, notes, favorite
// flag, and TOTP secret in either local v2 or active v3 vaults.
func (a *App) AddAccountDetails(input AccountInput) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.isLockedLocked() {
		return errors.New("хранилище заблокировано")
	}
	clean, err := sanitizeAccountInput(input)
	if err != nil {
		return err
	}
	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return err
	}
	newAcc := Account{
		ID:         hex.EncodeToString(idBytes),
		Title:      clean.Title,
		Login:      clean.Login,
		Password:   clean.Password,
		URL:        clean.URL,
		Notes:      clean.Notes,
		Favorite:   clean.Favorite,
		TOTPSecret: clean.TOTPSecret,
		UpdatedAt:  time.Now().Unix(),
	}
	return a.updateVault(func(v *Vault) { v.Accounts = append(v.Accounts, newAcc) })
}

// UpdateAccountDetails updates an existing account (preserving and appending
// password history on password change) across both local v2 and synced v3.
func (a *App) UpdateAccountDetails(id string, input AccountInput, parent string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.isLockedLocked() {
		return errors.New("хранилище заблокировано")
	}
	clean, err := sanitizeAccountInput(input)
	if err != nil {
		return err
	}
	now := time.Now().Unix()

	if a.devices != nil && a.devices.config.Confirmed != nil && !a.devices.config.Local {
		if parent == "" {
			return errors.New("Обновите список v3 перед правкой")
		}
		existing, ok := a.findUnlockedAccountLocked(id)
		if !ok {
			return errors.New("запись не найдена")
		}
		history := existing.PasswordHistory
		if existing.Password != clean.Password {
			history = appendPasswordHistory(existing.PasswordHistory, existing.Password, existing.UpdatedAt)
		}
		totpSecret := clean.TOTPSecret
		if clean.KeepExistingTOTP && totpSecret == "" {
			totpSecret = existing.TOTPSecret
		}
		acc := Account{
			ID:              id,
			Title:           clean.Title,
			Login:           clean.Login,
			Password:        clean.Password,
			URL:             clean.URL,
			Notes:           clean.Notes,
			Favorite:        clean.Favorite,
			TOTPSecret:      totpSecret,
			PasswordHistory: history,
			UpdatedAt:       now,
		}
		data, err := json.Marshal(acc)
		if err != nil {
			return err
		}
		defer clear(data)
		if err = a.devices.queue(id, "", data, false, []string{parent}); err != nil {
			return err
		}
		return a.refreshDeviceAccountsLocked()
	}

	index := -1
	for i, acc := range a.vault.Accounts {
		if acc.ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return errors.New("запись не найдена")
	}
	return a.updateVault(func(v *Vault) {
		cur := v.Accounts[index]
		history := cur.PasswordHistory
		if cur.Password != clean.Password {
			history = appendPasswordHistory(cur.PasswordHistory, cur.Password, cur.UpdatedAt)
		}
		v.Accounts[index].Title = clean.Title
		v.Accounts[index].Login = clean.Login
		v.Accounts[index].Password = clean.Password
		v.Accounts[index].URL = clean.URL
		v.Accounts[index].Notes = clean.Notes
		v.Accounts[index].Favorite = clean.Favorite
		if !clean.KeepExistingTOTP || clean.TOTPSecret != "" {
			v.Accounts[index].TOTPSecret = clean.TOTPSecret
		}
		v.Accounts[index].PasswordHistory = history
		v.Accounts[index].UpdatedAt = now
	})
}

// ToggleAccountFavorite flips the Favorite star flag for an account in either
// local v2 or synced v3 vaults.
func (a *App) ToggleAccountFavorite(id, parent string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.isLockedLocked() {
		return errors.New("хранилище заблокировано")
	}
	if a.devices != nil && a.devices.config.Confirmed != nil && !a.devices.config.Local {
		if parent == "" {
			return errors.New("Обновите список v3 перед правкой")
		}
		existing, ok := a.findUnlockedAccountLocked(id)
		if !ok {
			return errors.New("запись не найдена")
		}
		existing.Favorite = !existing.Favorite
		existing.SyncVersion = ""
		data, err := json.Marshal(existing)
		if err != nil {
			return err
		}
		defer clear(data)
		if err = a.devices.queue(id, "", data, false, []string{parent}); err != nil {
			return err
		}
		return a.refreshDeviceAccountsLocked()
	}

	index := -1
	for i, acc := range a.vault.Accounts {
		if acc.ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return errors.New("запись не найдена")
	}
	return a.updateVault(func(v *Vault) {
		v.Accounts[index].Favorite = !v.Accounts[index].Favorite
	})
}

func (a *App) findUnlockedAccountLocked(id string) (Account, bool) {
	if a.vault != nil {
		for _, acc := range a.vault.Accounts {
			if acc.ID == id {
				return acc, true
			}
		}
	}
	if a.devices != nil {
		accounts, err := a.devices.accounts(context.Background())
		if err == nil {
			for _, acc := range accounts {
				if acc.ID == id {
					return acc, true
				}
			}
		}
	}
	return Account{}, false
}

// GetAccountTOTPCode computes the current 6-digit TOTP code and remaining
// window seconds for an account with a configured TOTPSecret.
func (a *App) GetAccountTOTPCode(id string) (AccountTOTPCode, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.isLockedLocked() || a.vault == nil {
		return AccountTOTPCode{}, errors.New("хранилище заблокировано")
	}
	acc, ok := a.findUnlockedAccountLocked(id)
	if !ok {
		return AccountTOTPCode{}, errors.New("запись не найдена")
	}
	if acc.TOTPSecret == "" {
		return AccountTOTPCode{}, errors.New("для этой записи не настроен TOTP")
	}
	now := time.Now()
	code, err := totp.GenerateCode(acc.TOTPSecret, now)
	if err != nil {
		return AccountTOTPCode{}, errors.New("не удалось сгенерировать код TOTP для записи")
	}
	const period = 30
	remaining := period - int(now.Unix()%period)
	return AccountTOTPCode{
		Code:      code,
		Remaining: remaining,
		Period:    period,
	}, nil
}

// Curated 256-word (8 bits/word) unambiguous lowercase passphrase wordlist.
var passphraseWordlist = [...]string{
	"acorn", "alder", "amber", "anchor", "anise", "apple", "apron", "arbor",
	"arrow", "aspen", "atlas", "attic", "autumn", "badge", "baker", "bamboo",
	"banner", "barley", "barrel", "basalt", "basket", "beacon", "beaver", "beech",
	"belfry", "berry", "birch", "bison", "bloom", "bluff", "boulder", "branch",
	"breeze", "bridge", "brook", "brush", "bucket", "cabin", "cable", "cactus",
	"cairn", "camel", "camera", "candle", "canopy", "canyon", "carbon", "carpet",
	"carrot", "castle", "cedar", "cellar", "chalk", "cherry", "chisel", "cider",
	"cinder", "citrus", "clasp", "cliff", "cloak", "clock", "cloud", "clover",
	"cobalt", "coffee", "collar", "comet", "compass", "copper", "coral", "cornet",
	"cotton", "cougar", "cradle", "crater", "creek", "crest", "crown", "crystal",
	"curtain", "cypress", "dagger", "daisy", "dancer", "delta", "desert", "diadem",
	"dipper", "dolphin", "domino", "donkey", "dragon", "drizzle", "drum", "dune",
	"eagle", "earth", "ebony", "echo", "eddy", "elder", "elm", "ember",
	"emerald", "engine", "ermine", "falcon", "feather", "fennel", "ferret", "ferry",
	"fiddle", "field", "figure", "finch", "fjord", "flame", "flannel", "flint",
	"flower", "flute", "forest", "forge", "fossil", "fountain", "fox", "frost",
	"funnel", "galaxy", "garden", "garnet", "geyser", "ginger", "glacier", "glade",
	"globe", "goblet", "granite", "gravel", "griffin", "grove", "guitar", "harbor",
	"harvest", "hawk", "hazel", "hearth", "heather", "helmet", "heron", "hickory",
	"hollow", "honey", "horizon", "hornet", "icicle", "iguana", "indigo", "inlet",
	"island", "ivory", "jacket", "jade", "jaguar", "jasper", "juniper", "kayak",
	"kennel", "kernel", "kettle", "kestrel", "kimono", "kitten", "knoll", "koala",
	"ladder", "lagoon", "lantern", "larch", "larder", "lark", "laurel", "lemon",
	"leopard", "lichen", "lilac", "linden", "linnet", "lizard", "locket", "lotus",
	"lumber", "lynx", "magnet", "magpie", "mahogany", "mallow", "mango", "mantle",
	"maple", "marble", "margin", "marina", "marmot", "meadow", "melon", "meteor",
	"mica", "millet", "mineral", "mirror", "mitten", "monarch", "monsoon", "moose",
	"mortar", "mosaic", "moss", "muffin", "mullet", "mustard", "myrtle", "narwhal",
	"nectar", "needle", "nettle", "nickel", "nimbus", "nutmeg", "oak", "oasis",
	"oatmeal", "obsidian", "ocelot", "ochre", "octave", "olive", "onyx", "opal",
	"orange", "orchard", "orchid", "oriole", "osprey", "otter", "owl", "oyster",
	"paddle", "pagoda", "palace", "panda", "panther", "papaya", "paper", "parcel",
}

// GeneratePassphrase generates a CSPRNG passphrase of 4..8 words separated by
// separator (default "-"), optionally appending a random 2-digit number.
func (a *App) GeneratePassphrase(words int, separator string, includeNumber bool) (string, error) {
	if words < 4 {
		words = 4
	}
	if words > 8 {
		words = 8
	}
	switch separator {
	case "-", ".", "_", " ":
	default:
		separator = "-"
	}
	chosen := make([]string, words)
	limit := big.NewInt(int64(len(passphraseWordlist)))
	for i := 0; i < words; i++ {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		word := passphraseWordlist[n.Int64()]
		if i == 0 {
			word = strings.ToUpper(word[:1]) + word[1:]
		}
		chosen[i] = word
	}
	phrase := strings.Join(chosen, separator)
	if includeNumber {
		num, err := rand.Int(rand.Reader, big.NewInt(90))
		if err != nil {
			return "", err
		}
		phrase = fmt.Sprintf("%s%s%02d", phrase, separator, num.Int64()+10)
	}
	return phrase, nil
}
