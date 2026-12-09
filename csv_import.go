package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	maxCSVImportBytes = 4 << 20 // 4 MiB
	maxCSVImportRows  = 5000
)

var (
	errCSVImportLocked  = errors.New("разблокируйте хранилище перед импортом CSV")
	errCSVImportTooBig  = errors.New("CSV-файл превышает допустимый размер (4 МБ) или лимит 5000 записей")
	errCSVImportEmpty   = errors.New("в CSV-файле не найдено подходящих записей для импорта")
	errCSVImportExpired = errors.New("предпросмотр CSV-импорта истёк; выберите файл заново")
	errCSVImportChoice  = errors.New("некорректный выбор записей для импорта")
)

var chooseCSVImportFile = func(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", ErrVaultDataLocation
	}
	return wailsruntime.OpenFileDialog(ctx, wailsruntime.OpenDialogOptions{
		Title: "Выберите CSV-файл паролей (Chrome, Edge, Firefox, Bitwarden)",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "CSV файлы (*.csv)", Pattern: "*.csv"},
		},
	})
}

// CSVImportRowPreview exposes only non-secret row metadata to the UI.
// Plaintext passwords never leave Go memory during preview.
type CSVImportRowPreview struct {
	Index     int    `json:"index"`
	Title     string `json:"title"`
	Category  string `json:"category"`
	Login     string `json:"login"`
	URL       string `json:"url,omitempty"`
	HasTOTP   bool   `json:"hasTOTP,omitempty"`
	HasNotes  bool   `json:"hasNotes,omitempty"`
	Duplicate bool   `json:"duplicate,omitempty"`
	Conflict  bool   `json:"conflict,omitempty"`
}

// CSVImportPreview describes a validated, staged CSV import waiting for explicit user confirmation.
type CSVImportPreview struct {
	Token          string                `json:"token"`
	FileName       string                `json:"fileName"`
	DetectedFormat string                `json:"detectedFormat"`
	TotalRows      int                   `json:"totalRows"`
	SkippedRows    int                   `json:"skippedRows"`
	DuplicateCount int                   `json:"duplicateCount"`
	ConflictCount  int                   `json:"conflictCount"`
	Records        []CSVImportRowPreview `json:"records"`
}

type csvImportChallenge struct {
	token   string
	expires time.Time
	timer   *time.Timer
	records []AccountInput
}

func (a *App) clearPendingCSVImportLocked() {
	if a.pendingCSVImport.timer != nil {
		a.pendingCSVImport.timer.Stop()
	}
	for i := range a.pendingCSVImport.records {
		a.pendingCSVImport.records[i] = AccountInput{}
	}
	a.pendingCSVImport = csvImportChallenge{}
}

func detectCSVDelimiter(sample []byte) rune {
	firstLine := sample
	if idx := bytes.IndexByte(sample, '\n'); idx >= 0 {
		firstLine = sample[:idx]
	}
	if bytes.Count(firstLine, []byte{';'}) > bytes.Count(firstLine, []byte{','}) {
		return ';'
	}
	return ','
}

func parseBrowserCSV(raw []byte) (format string, parsed []AccountInput, skipped int, err error) {
	if len(raw) == 0 {
		return "", nil, 0, errCSVImportEmpty
	}
	if len(raw) > maxCSVImportBytes {
		return "", nil, 0, errCSVImportTooBig
	}
	// Strip UTF-8 BOM if present.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	reader := csv.NewReader(bytes.NewReader(raw))
	reader.Comma = detectCSVDelimiter(raw)
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true

	header, err := reader.Read()
	if err != nil {
		return "", nil, 0, errors.New("не удалось прочитать заголовки CSV-файла")
	}

	cols := make(map[string]int, len(header))
	for i, h := range header {
		key := strings.ToLower(strings.TrimSpace(h))
		if key != "" {
			if _, exists := cols[key]; !exists {
				cols[key] = i
			}
		}
	}

	colIndex := func(names ...string) int {
		for _, n := range names {
			if idx, ok := cols[n]; ok {
				return idx
			}
		}
		return -1
	}

	idxTitle := colIndex("name", "title", "account", "service", "site")
	idxURL := colIndex("url", "login_uri", "website", "web site", "hostname", "origin")
	idxLogin := colIndex("username", "login_username", "login", "user", "email")
	idxPass := colIndex("password", "login_password", "pass")
	idxNotes := colIndex("note", "notes", "comment", "comments", "extra")
	idxCategory := colIndex("folder", "group", "category", "grouping")
	idxTOTP := colIndex("login_totp", "totp", "otp", "2fa")
	idxFav := colIndex("favorite", "fav", "starred")
	idxType := colIndex("type")

	if idxPass < 0 {
		return "", nil, 0, errors.New("в CSV-файле не найдена колонка с паролем (password / login_password)")
	}

	hasCol := func(name string) bool {
		_, ok := cols[name]
		return ok
	}
	switch {
	case hasCol("login_password") || hasCol("login_username"):
		format = "Bitwarden CSV"
	case hasCol("httprealm") || hasCol("formactionorigin"):
		format = "Firefox CSV"
	case hasCol("name") && hasCol("url") && hasCol("username"):
		format = "Chrome / Edge CSV"
	default:
		format = "CSV"
	}

	cell := func(row []string, idx int) string {
		if idx < 0 || idx >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[idx])
	}

	rowCount := 0
	for {
		row, readErr := reader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			skipped++
			continue
		}
		rowCount++
		if rowCount > maxCSVImportRows {
			return "", nil, 0, errCSVImportTooBig
		}

		// Skip non-login Bitwarden rows (e.g., secure notes, cards, identities).
		if idxType >= 0 {
			rowType := strings.ToLower(cell(row, idxType))
			if rowType != "" && rowType != "login" {
				skipped++
				continue
			}
		}

		pass := cell(row, idxPass)
		if pass == "" {
			skipped++
			continue
		}
		rawURL := cell(row, idxURL)
		login := cell(row, idxLogin)
		title := cell(row, idxTitle)

		if title == "" && rawURL != "" {
			if u, parseErr := url.Parse(rawURL); parseErr == nil && u.Hostname() != "" {
				title = strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
			} else {
				title = rawURL
			}
		}
		if title == "" {
			title = login
		}
		if title == "" {
			skipped++
			continue
		}
		if login == "" {
			login = title
		}

		// Clean optional fields gracefully so one messy browser URL/TOTP does not abort the whole import.
		cleanURL, urlErr := sanitizeAccountURL(rawURL)
		if urlErr != nil {
			cleanURL = ""
		}
		cleanNotes, notesErr := sanitizeAccountNotes(cell(row, idxNotes))
		if notesErr != nil {
			cleanNotes = ""
		}
		cleanTOTP, totpErr := normalizeAccountTOTPSecret(cell(row, idxTOTP))
		if totpErr != nil {
			cleanTOTP = ""
		}

		category := cell(row, idxCategory)
		if category == "" {
			category = "Общие"
		}
		// Keep single delimiter convention safe.
		title = strings.ReplaceAll(title, "|||", " ")
		category = strings.ReplaceAll(category, "|||", " ")

		favStr := strings.ToLower(cell(row, idxFav))
		fav := favStr == "1" || favStr == "true" || favStr == "yes"

		parsed = append(parsed, AccountInput{
			Title:      fmt.Sprintf("%s|||%s", title, category),
			Login:      login,
			Password:   pass,
			URL:        cleanURL,
			Notes:      cleanNotes,
			Favorite:   fav,
			TOTPSecret: cleanTOTP,
		})
	}

	if len(parsed) == 0 {
		return "", nil, skipped, errCSVImportEmpty
	}
	return format, parsed, skipped, nil
}

// SelectAndPreviewCSVImport opens the native file picker for a browser/manager
// CSV export, validates and classifies rows against existing accounts, and
// stages the parsed records behind a short-lived single-use confirmation token.
func (a *App) SelectAndPreviewCSVImport() (CSVImportPreview, error) {
	a.mu.Lock()
	if a.isLockedLocked() || a.vault == nil {
		a.mu.Unlock()
		return CSVImportPreview{}, errCSVImportLocked
	}
	if a.csvDialogOpen {
		a.mu.Unlock()
		return CSVImportPreview{}, errors.New("выбор CSV-файла уже открыт")
	}
	ctx := a.ctx
	a.csvDialogOpen = true
	a.csvDialogGeneration++
	gen := a.csvDialogGeneration
	a.mu.Unlock()

	selectedPath, dialogErr := chooseCSVImportFile(ctx)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.csvDialogGeneration != gen {
		return CSVImportPreview{}, errCSVImportExpired
	}
	a.csvDialogOpen = false
	if dialogErr != nil {
		return CSVImportPreview{}, dialogErr
	}
	if strings.TrimSpace(selectedPath) == "" {
		return CSVImportPreview{}, nil // User cancelled file dialog cleanly.
	}
	if a.isLockedLocked() || a.vault == nil {
		return CSVImportPreview{}, errCSVImportLocked
	}
	return a.stageCSVImportFromPathLocked(selectedPath)
}

func (a *App) stageCSVImportFromPathLocked(selectedPath string) (CSVImportPreview, error) {
	vaultDir, err := activeVaultStorageDirectory()
	if err != nil {
		return CSVImportPreview{}, err
	}
	cleanPath, err := externalBackupPath(selectedPath, vaultDir)
	if err != nil {
		return CSVImportPreview{}, err
	}
	info, err := os.Lstat(cleanPath)
	if err != nil {
		return CSVImportPreview{}, err
	}
	if !info.Mode().IsRegular() {
		return CSVImportPreview{}, errors.New("выберите обычный CSV-файл")
	}
	if info.Size() > maxCSVImportBytes {
		return CSVImportPreview{}, errCSVImportTooBig
	}
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return CSVImportPreview{}, err
	}
	defer wipeBytes(raw)

	format, parsed, skipped, err := parseBrowserCSV(raw)
	if err != nil {
		return CSVImportPreview{}, err
	}

	// Build lookup maps from current accounts for duplicate/conflict detection.
	existing := a.vault.Accounts
	if a.devices != nil {
		if live, devErr := a.devices.accounts(context.Background()); devErr == nil {
			existing = live
		}
	}
	type pairKey struct{ title, login string }
	existingByPair := make(map[pairKey][]string, len(existing))
	for _, acc := range existing {
		t, _, _ := strings.Cut(acc.Title, "|||")
		k := pairKey{title: strings.ToLower(strings.TrimSpace(t)), login: strings.ToLower(strings.TrimSpace(acc.Login))}
		existingByPair[k] = append(existingByPair[k], acc.Password)
	}

	rows := make([]CSVImportRowPreview, 0, len(parsed))
	dupCount, conflictCount := 0, 0
	for i, item := range parsed {
		t, cat, _ := strings.Cut(item.Title, "|||")
		if cat == "" {
			cat = "Общие"
		}
		k := pairKey{title: strings.ToLower(strings.TrimSpace(t)), login: strings.ToLower(strings.TrimSpace(item.Login))}
		dup, conflict := false, false
		if passwords, found := existingByPair[k]; found {
			for _, p := range passwords {
				if p == item.Password {
					dup = true
					break
				}
			}
			if !dup {
				conflict = true
			}
		}
		if dup {
			dupCount++
		}
		if conflict {
			conflictCount++
		}
		rows = append(rows, CSVImportRowPreview{
			Index:     i,
			Title:     t,
			Category:  cat,
			Login:     item.Login,
			URL:       item.URL,
			HasTOTP:   item.TOTPSecret != "",
			HasNotes:  item.Notes != "",
			Duplicate: dup,
			Conflict:  conflict,
		})
	}

	a.clearPendingCSVImportLocked()
	token, err := newChallengeToken()
	if err != nil {
		return CSVImportPreview{}, err
	}
	expires := time.Now().Add(recoveryChallengeLifetime)
	a.pendingCSVImport = csvImportChallenge{
		token:   token,
		expires: expires,
		records: parsed,
	}
	a.pendingCSVImport.timer = time.AfterFunc(time.Until(expires), func() {
		a.CancelCSVImport(token)
	})
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()

	return CSVImportPreview{
		Token:          token,
		FileName:       filepath.Base(cleanPath),
		DetectedFormat: format,
		TotalRows:      len(parsed),
		SkippedRows:    skipped,
		DuplicateCount: dupCount,
		ConflictCount:  conflictCount,
		Records:        rows,
	}, nil
}

// ConfirmCSVImport persists the user-selected staged CSV rows into either local
// v2 or active v3 vaults and immediately wipes the staged challenge.
func (a *App) ConfirmCSVImport(token string, indices []int) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.isLockedLocked() || a.vault == nil {
		a.clearPendingCSVImportLocked()
		return 0, errCSVImportLocked
	}
	pending := a.pendingCSVImport
	if !challengeMatches(pending.token, token) || !time.Now().Before(pending.expires) {
		a.clearPendingCSVImportLocked()
		return 0, errCSVImportExpired
	}
	defer a.clearPendingCSVImportLocked()

	if len(indices) == 0 {
		return 0, nil
	}
	// Deduplicate and validate selected indices.
	seen := make(map[int]struct{}, len(indices))
	ordered := make([]int, 0, len(indices))
	for _, idx := range indices {
		if idx < 0 || idx >= len(pending.records) {
			return 0, errCSVImportChoice
		}
		if _, dup := seen[idx]; dup {
			continue
		}
		seen[idx] = struct{}{}
		ordered = append(ordered, idx)
	}
	sort.Ints(ordered)

	now := time.Now().Unix()
	toAdd := make([]Account, 0, len(ordered))
	for _, idx := range ordered {
		item := pending.records[idx]
		idBytes := make([]byte, 8)
		if _, err := rand.Read(idBytes); err != nil {
			return 0, err
		}
		toAdd = append(toAdd, Account{
			ID:         hex.EncodeToString(idBytes),
			Title:      item.Title,
			Login:      item.Login,
			Password:   item.Password,
			URL:        item.URL,
			Notes:      item.Notes,
			Favorite:   item.Favorite,
			TOTPSecret: item.TOTPSecret,
			UpdatedAt:  now,
		})
	}

	// Active synced v3 workspace path.
	if a.devices != nil && a.devices.config.Confirmed != nil && !a.devices.config.Local {
		for _, acc := range toAdd {
			data, err := json.Marshal(acc)
			if err != nil {
				return 0, err
			}
			err = a.devices.queue(acc.ID, "", data, false, nil)
			clear(data)
			if err != nil {
				return 0, err
			}
		}
		if err := a.refreshDeviceAccountsLocked(); err != nil {
			return 0, err
		}
		a.lastActivity = time.Now()
		a.armIdleTimerLocked()
		return len(toAdd), nil
	}

	if err := a.updateVault(func(v *Vault) {
		v.Accounts = append(v.Accounts, toAdd...)
	}); err != nil {
		return 0, err
	}
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()
	return len(toAdd), nil
}

func (a *App) CancelCSVImport(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if challengeMatches(a.pendingCSVImport.token, token) {
		a.clearPendingCSVImportLocked()
	}
}
