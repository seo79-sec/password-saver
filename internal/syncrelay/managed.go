package syncrelay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
)

const (
	managedAppID             = 0x50534d52 // "PSMR"
	maxInvitationBytes       = 4096
	maxPairingRequestBytes   = 512
	maxPairingAnswerBytes    = (8 << 20) + 4096
	managedTimestampSkew     = 5 * time.Minute
	defaultPairingTTL        = 10 * time.Minute
	defaultMaxOpenPerSpace   = 4
	defaultMaxTotalPairings  = 1024
	maxFailedLookupsPerMin   = 30
	crockfordAlphabet        = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	managedCreateDomain      = "PasswordSaver/managed-relay/pairing-create/v1"
	managedRequestDomain     = "PasswordSaver/managed-relay/pairing-request/v1"
	managedStatusDomain      = "PasswordSaver/managed-relay/pairing-status/v1"
	managedApproveDomain     = "PasswordSaver/managed-relay/pairing-approve/v1"
	managedClaimDomain       = "PasswordSaver/managed-relay/pairing-claim/v1"
	managedCancelDomain      = "PasswordSaver/managed-relay/pairing-cancel/v1"
	managedProvisionDomain   = "PasswordSaver/managed-relay/space-provision/v1"
)

// ManagedOptions controls multi-space quotas and pairing lifetimes for ManagedRelay.
type ManagedOptions struct {
	MaxSpaces               int
	PairingTTL              time.Duration
	MaxOpenPairingsPerSpace int
	MaxTotalPairings        int
	Now                     func() time.Time
}

// ManagedRelay serves durable, space-isolated HTTPS sync logs plus one-time
// authenticated pairing slots. No passwords, keys, tokens, or envelopes are logged.
type ManagedRelay struct {
	db                      *sql.DB
	maxSpaces               int
	pairingTTL              time.Duration
	maxOpenPairingsPerSpace int
	maxTotalPairings        int
	now                     func() time.Time

	rateMu        sync.Mutex
	failedWindow  time.Time
	failedLookups int
}

// OpenManaged opens or initializes a durable managed relay SQLite database.
func OpenManaged(path string, opts ManagedOptions) (*ManagedRelay, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(filepath.ToSlash(abs), "//") {
		return nil, errors.New("relay requires local storage")
	}
	file, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	file.Close()
	q := url.Values{"_txlock": {"immediate"}, "_pragma": {"busy_timeout(5000)", "synchronous(FULL)", "trusted_schema(OFF)"}}
	db, err := sql.Open("sqlite3", "file:"+(&url.URL{Path: filepath.ToSlash(abs)}).EscapedPath()+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		db.Close()
		return nil, err
	}
	defer tx.Rollback()
	var appID int
	err = tx.QueryRow(`PRAGMA application_id`).Scan(&appID)
	if err == nil && appID == 0 {
		var count int
		err = tx.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'`).Scan(&count)
		if err == nil && count != 0 {
			err = errors.New("relay refuses an unrecognized database")
		}
		if err == nil {
			_, err = tx.Exec(`PRAGMA application_id=0x50534d52;
CREATE TABLE managed_meta (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL CHECK(version=1));
INSERT OR IGNORE INTO managed_meta VALUES(1,1);
CREATE TABLE IF NOT EXISTS managed_spaces (space_id TEXT PRIMARY KEY, owner_device TEXT NOT NULL, owner_pub BLOB NOT NULL CHECK(length(owner_pub)=32), created_at INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS managed_access (space_id TEXT NOT NULL, device TEXT NOT NULL, digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32), owner INTEGER NOT NULL CHECK(owner IN(0,1)), PRIMARY KEY(space_id,device)) STRICT;
CREATE TABLE IF NOT EXISTS managed_envelopes (space_id TEXT NOT NULL, cursor INTEGER NOT NULL, wire BLOB NOT NULL CHECK(length(wire) BETWEEN 1 AND 65792), PRIMARY KEY(space_id,cursor), UNIQUE(space_id,wire)) STRICT;
CREATE TABLE IF NOT EXISTS managed_retirements (space_id TEXT NOT NULL, id TEXT NOT NULL, device TEXT NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(space_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS managed_archive (space_id TEXT NOT NULL, retirement TEXT NOT NULL, cursor INTEGER NOT NULL, wire BLOB NOT NULL, PRIMARY KEY(space_id,retirement,cursor)) STRICT;
CREATE TABLE IF NOT EXISTS managed_pairings (code_hash BLOB PRIMARY KEY CHECK(length(code_hash)=32), space_id TEXT NOT NULL, owner_device TEXT NOT NULL, owner_pub BLOB NOT NULL CHECK(length(owner_pub)=32), invitation BLOB NOT NULL, state TEXT NOT NULL CHECK(state IN('open','requested','approved','claimed','cancelled')), created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, recipient_device TEXT NOT NULL DEFAULT '', recipient_pub BLOB NOT NULL DEFAULT x'', request_wire BLOB NOT NULL DEFAULT x'', answer_wire BLOB NOT NULL DEFAULT x'', recipient_token TEXT NOT NULL DEFAULT '') STRICT;`)
		}
	} else if err == nil && appID != managedAppID {
		err = errors.New("unsupported managed relay database")
	}
	if err == nil {
		var version int
		err = tx.QueryRow(`SELECT version FROM managed_meta WHERE id=1`).Scan(&version)
		if err == nil && version != 1 {
			err = errors.New("unsupported managed relay database version")
		}
	}
	if err == nil {
		var count int
		err = tx.QueryRow(`SELECT (SELECT count(*) FROM managed_spaces)+(SELECT count(*) FROM managed_access)+(SELECT count(*) FROM managed_envelopes)+(SELECT count(*) FROM managed_pairings)`).Scan(&count)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err == nil {
		var mode string
		err = db.QueryRow(`PRAGMA journal_mode=DELETE`).Scan(&mode)
		if err == nil && !strings.EqualFold(mode, "delete") {
			err = errors.New("managed relay requires DELETE journal mode")
		}
	}
	if err != nil {
		tx.Rollback()
		db.Close()
		return nil, err
	}
	maxSpaces := opts.MaxSpaces
	if maxSpaces <= 0 {
		maxSpaces = 1
	}
	ttl := opts.PairingTTL
	if ttl <= 0 {
		ttl = defaultPairingTTL
	}
	maxOpen := opts.MaxOpenPairingsPerSpace
	if maxOpen <= 0 {
		maxOpen = defaultMaxOpenPerSpace
	}
	maxTotal := opts.MaxTotalPairings
	if maxTotal <= 0 {
		maxTotal = defaultMaxTotalPairings
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ManagedRelay{
		db:                      db,
		maxSpaces:               maxSpaces,
		pairingTTL:              ttl,
		maxOpenPairingsPerSpace: maxOpen,
		maxTotalPairings:        maxTotal,
		now:                     nowFn,
	}, nil
}

func (m *ManagedRelay) Close() error { return m.db.Close() }

func normalizePairingCode(raw string) (string, [32]byte, bool) {
	cleaned := strings.ToUpper(strings.TrimSpace(raw))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	if len(cleaned) != 12 {
		return "", [32]byte{}, false
	}
	for i := 0; i < len(cleaned); i++ {
		if !strings.ContainsRune(crockfordAlphabet, rune(cleaned[i])) {
			return "", [32]byte{}, false
		}
	}
	formatted := cleaned[0:4] + "-" + cleaned[4:8] + "-" + cleaned[8:12]
	return formatted, sha256.Sum256([]byte("PasswordSaver/pairing-code/v1:" + cleaned)), true
}

func generatePairingCode() (string, [32]byte, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, err
	}
	defer clear(raw[:])
	var buf [12]byte
	for i := range buf {
		buf[i] = crockfordAlphabet[int(raw[i])%len(crockfordAlphabet)]
	}
	formatted, digest, _ := normalizePairingCode(string(buf[:]))
	clear(buf[:])
	return formatted, digest, nil
}

func generateBearerToken() (string, [32]byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, err
	}
	defer clear(raw[:])
	encoded := relayTokenEncoding.EncodeToString(raw[:])
	return encoded, sha256.Sum256(raw[:]), nil
}

func managedSignMessage(domain string, parts ...[]byte) []byte {
	var out []byte
	out = append(out, domain...)
	for _, p := range parts {
		out = append(out, 0)
		out = append(out, p...)
	}
	return out
}

func (m *ManagedRelay) checkTimestamp(ts int64) bool {
	now := m.now().UTC()
	t := time.Unix(ts, 0).UTC()
	delta := now.Sub(t)
	if delta < 0 {
		delta = -delta
	}
	return delta <= managedTimestampSkew
}

func (m *ManagedRelay) allowLookupAttempt() bool {
	m.rateMu.Lock()
	defer m.rateMu.Unlock()
	now := m.now()
	if m.failedWindow.IsZero() || now.Sub(m.failedWindow) >= time.Minute {
		m.failedWindow = now
		m.failedLookups = 0
	}
	return m.failedLookups < maxFailedLookupsPerMin
}

func (m *ManagedRelay) recordFailedLookup() {
	m.rateMu.Lock()
	defer m.rateMu.Unlock()
	now := m.now()
	if m.failedWindow.IsZero() || now.Sub(m.failedWindow) >= time.Minute {
		m.failedWindow = now
		m.failedLookups = 0
	}
	m.failedLookups++
}

func (m *ManagedRelay) pruneExpiredLocked(ctx context.Context, tx *sql.Tx) error {
	nowUnix := m.now().Unix()
	_, err := tx.ExecContext(ctx, `DELETE FROM managed_pairings WHERE expires_at <= ? OR state IN ('claimed','cancelled')`, nowUnix)
	return err
}

func (m *ManagedRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		http.Error(w, "TLS required", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if strings.HasPrefix(r.URL.Path, "/v1/managed/") {
		m.serveManaged(w, r)
		return
	}
	m.serveSync(w, r)
}

func (m *ManagedRelay) lookupAccess(ctx context.Context, digest [32]byte) (spaceID string, owner bool, status int) {
	err := m.db.QueryRowContext(ctx, `SELECT space_id, owner FROM managed_access WHERE digest=?`, digest[:]).Scan(&spaceID, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, http.StatusUnauthorized
	}
	if err != nil {
		return "", false, http.StatusServiceUnavailable
	}
	return spaceID, owner, http.StatusOK
}

func (m *ManagedRelay) serveSync(w http.ResponseWriter, r *http.Request) {
	digest, ok := bearerTokenHash(r.Header.Values("Authorization"))
	if !ok {
		writeUnauthorized(w)
		return
	}
	_, owner, status := m.lookupAccess(r.Context(), digest)
	if status == http.StatusUnauthorized {
		writeUnauthorized(w)
		return
	}
	if status != http.StatusOK {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path == "/v1/revoke" && r.Method == http.MethodPost && owner {
		m.handleRevoke(w, r, digest)
		return
	}
	if r.URL.Path != envelopesPath || (r.URL.RawQuery != "" && r.Method != http.MethodGet) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodPost:
		m.handlePostEnvelope(w, r, digest)
	case http.MethodGet:
		m.handleGetEnvelopes(w, r, digest)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (m *ManagedRelay) handleRevoke(w http.ResponseWriter, r *http.Request, digest [32]byte) {
	var body struct {
		Device     string `json:"device"`
		Transition string `json:"transition"`
		NextHash   string `json:"nextHash"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 320))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || !isLowerHex(body.Device, 16) || !isLowerHex(body.Transition, 32) {
		http.Error(w, "invalid device", http.StatusBadRequest)
		return
	}
	next, err := hex.DecodeString(body.NextHash)
	if err != nil || len(next) != 32 || hex.EncodeToString(next) != body.NextHash {
		http.Error(w, "invalid next token hash", http.StatusBadRequest)
		return
	}
	tx, err := m.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	var spaceID string
	var txOwner bool
	if err = tx.QueryRowContext(r.Context(), `SELECT space_id, owner FROM managed_access WHERE digest=?`, digest[:]).Scan(&spaceID, &txOwner); errors.Is(err, sql.ErrNoRows) || (err == nil && !txOwner) {
		writeUnauthorized(w)
		return
	} else if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	var savedDevice string
	var savedHash []byte
	err = tx.QueryRowContext(r.Context(), `SELECT device, digest FROM managed_retirements WHERE space_id=? AND id=?`, spaceID, body.Transition).Scan(&savedDevice, &savedHash)
	if err == nil {
		if savedDevice != body.Device || hex.EncodeToString(savedHash) != body.NextHash {
			http.Error(w, "retirement changed", http.StatusConflict)
			return
		}
		_ = tx.Rollback()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	res, err := tx.ExecContext(r.Context(), `DELETE FROM managed_access WHERE space_id=? AND device=? AND owner=0`, spaceID, body.Device)
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	if count, _ := res.RowsAffected(); count != 1 {
		http.Error(w, "device is not a recipient", http.StatusConflict)
		return
	}
	_, err = tx.ExecContext(r.Context(), `INSERT INTO managed_archive SELECT space_id, ?, cursor, wire FROM managed_envelopes WHERE space_id=?`, body.Transition, spaceID)
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `DELETE FROM managed_envelopes WHERE space_id=?`, spaceID)
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `UPDATE managed_access SET digest=? WHERE space_id=? AND digest=? AND owner=1`, next, spaceID, digest[:])
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `INSERT INTO managed_retirements VALUES(?,?,?,?)`, spaceID, body.Transition, body.Device, next)
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `UPDATE managed_pairings SET state='cancelled', request_wire=x'', answer_wire=x'', recipient_token='' WHERE space_id=? AND state IN ('open','requested','approved')`, spaceID)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (m *ManagedRelay) handlePostEnvelope(w http.ResponseWriter, r *http.Request, digest [32]byte) {
	wire, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxEnvelopeSize))
	if readErr != nil || len(wire) == 0 {
		http.Error(w, "invalid envelope", http.StatusBadRequest)
		return
	}
	tx, err := m.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	var spaceID string
	var txOwner bool
	if err = tx.QueryRowContext(r.Context(), `SELECT space_id, owner FROM managed_access WHERE digest=?`, digest[:]).Scan(&spaceID, &txOwner); errors.Is(err, sql.ErrNoRows) {
		writeUnauthorized(w)
		return
	} else if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	var cursor uint64
	err = tx.QueryRowContext(r.Context(), `SELECT cursor FROM managed_envelopes WHERE space_id=? AND wire=?`, spaceID, wire).Scan(&cursor)
	if errors.Is(err, sql.ErrNoRows) {
		var count, size int
		err = tx.QueryRowContext(r.Context(), `SELECT count(*), coalesce(sum(length(wire)),0) FROM managed_envelopes WHERE space_id=?`, spaceID).Scan(&count, &size)
		if err == nil && (count >= 4096 || size+len(wire) > 4<<20) {
			http.Error(w, "relay quota exceeded", http.StatusInsufficientStorage)
			return
		}
		if err == nil {
			cursor = uint64(count + 1)
			_, err = tx.ExecContext(r.Context(), `INSERT INTO managed_envelopes VALUES(?,?,?)`, spaceID, cursor, wire)
		}
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		Cursor uint64 `json:"cursor"`
	}{cursor})
}

func (m *ManagedRelay) handleGetEnvelopes(w http.ResponseWriter, r *http.Request, digest [32]byte) {
	query, e := url.ParseQuery(r.URL.RawQuery)
	after, e1 := strconv.ParseUint(query.Get("after"), 10, 64)
	limit, e2 := strconv.Atoi(query.Get("limit"))
	if e != nil || e1 != nil || e2 != nil || len(query) != 2 || len(query["after"]) != 1 || len(query["limit"]) != 1 || limit < 1 || limit > MaxPageSize {
		http.Error(w, "invalid cursor", http.StatusBadRequest)
		return
	}
	tx, err := m.db.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	var spaceID string
	var txOwner bool
	if err = tx.QueryRowContext(r.Context(), `SELECT space_id, owner FROM managed_access WHERE digest=?`, digest[:]).Scan(&spaceID, &txOwner); errors.Is(err, sql.ErrNoRows) {
		_ = tx.Rollback()
		writeUnauthorized(w)
		return
	} else if err != nil {
		_ = tx.Rollback()
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	var last uint64
	if err = tx.QueryRowContext(r.Context(), `SELECT coalesce(max(cursor),0) FROM managed_envelopes WHERE space_id=?`, spaceID).Scan(&last); err != nil {
		_ = tx.Rollback()
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	if after > last {
		_ = tx.Rollback()
		http.Error(w, "invalid cursor", http.StatusBadRequest)
		return
	}
	rows, err := tx.QueryContext(r.Context(), `SELECT cursor, wire FROM managed_envelopes WHERE space_id=? AND cursor>? ORDER BY cursor LIMIT ?`, spaceID, after, limit)
	if err != nil {
		_ = tx.Rollback()
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	type entry struct {
		Cursor uint64 `json:"cursor"`
		Wire   string `json:"wire"`
	}
	entries := []entry{}
	next := after
	for rows.Next() {
		var c uint64
		var wire []byte
		if err = rows.Scan(&c, &wire); err != nil {
			break
		}
		entries = append(entries, entry{c, base64.StdEncoding.EncodeToString(wire)})
		next = c
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	_ = tx.Rollback()
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		Entries []entry `json:"entries"`
		Next    uint64  `json:"next"`
	}{entries, next})
}

func (m *ManagedRelay) serveManaged(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/managed/pairings":
		m.handleCreatePairing(w, r)
	case "/v1/managed/pairings/lookup":
		m.handleLookupPairing(w, r)
	case "/v1/managed/pairings/request":
		m.handleSubmitPairingRequest(w, r)
	case "/v1/managed/pairings/status":
		m.handlePairingStatus(w, r)
	case "/v1/managed/pairings/approve":
		m.handleApprovePairing(w, r)
	case "/v1/managed/pairings/claim":
		m.handleClaimPairing(w, r)
	case "/v1/managed/pairings/cancel":
		m.handleCancelPairing(w, r)
	case "/v1/managed/spaces/provision":
		m.handleProvisionSpace(w, r)
	default:
		http.NotFound(w, r)
	}
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return false
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return false
	}
	return true
}

func decodeHexExact(value string, n int) ([]byte, bool) {
	if !isLowerHex(value, n) {
		return nil, false
	}
	b, err := hex.DecodeString(value)
	return b, err == nil && len(b) == n
}

func (m *ManagedRelay) ensureSpaceOwnerLocked(ctx context.Context, tx *sql.Tx, spaceID, ownerDevice string, ownerPub []byte) (int, error) {
	var existingDevice string
	var existingPub []byte
	err := tx.QueryRowContext(ctx, `SELECT owner_device, owner_pub FROM managed_spaces WHERE space_id=?`, spaceID).Scan(&existingDevice, &existingPub)
	if err == nil {
		if existingDevice != ownerDevice || !bytes.Equal(existingPub, ownerPub) {
			return http.StatusForbidden, errors.New("space belongs to another owner")
		}
		return http.StatusOK, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return http.StatusServiceUnavailable, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM managed_spaces`).Scan(&count); err != nil {
		return http.StatusServiceUnavailable, err
	}
	if count >= m.maxSpaces {
		return http.StatusInsufficientStorage, errors.New("managed space limit reached")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO managed_spaces(space_id, owner_device, owner_pub, created_at) VALUES(?,?,?,?)`, spaceID, ownerDevice, ownerPub, m.now().Unix()); err != nil {
		return http.StatusServiceUnavailable, err
	}
	return http.StatusOK, nil
}

func (m *ManagedRelay) handleCreatePairing(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SpaceID     string `json:"spaceID"`
		OwnerDevice string `json:"ownerDevice"`
		OwnerPub    string `json:"ownerPub"`
		Invitation  []byte `json:"invitation"`
		Timestamp   int64  `json:"timestamp"`
		Signature   string `json:"signature"`
	}
	if !decodeStrictJSON(w, r, maxInvitationBytes+2048, &body) {
		return
	}
	ownerPub, okPub := decodeHexExact(body.OwnerPub, ed25519.PublicKeySize)
	sig, okSig := decodeHexExact(body.Signature, ed25519.SignatureSize)
	if !isLowerHex(body.SpaceID, 16) || !isLowerHex(body.OwnerDevice, 16) || !okPub || !okSig ||
		len(body.Invitation) == 0 || len(body.Invitation) > maxInvitationBytes || !m.checkTimestamp(body.Timestamp) {
		http.Error(w, "invalid pairing parameters", http.StatusBadRequest)
		return
	}
	invHash := sha256.Sum256(body.Invitation)
	msg := managedSignMessage(managedCreateDomain, []byte(body.SpaceID), []byte(body.OwnerDevice), invHash[:], []byte(strconv.FormatInt(body.Timestamp, 10)))
	if !ed25519.Verify(ed25519.PublicKey(ownerPub), msg, sig) {
		writeUnauthorized(w)
		return
	}
	code, codeHash, err := generatePairingCode()
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	now := m.now().UTC()
	expiresAt := now.Add(m.pairingTTL).Unix()
	tx, err := m.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	if err = m.pruneExpiredLocked(r.Context(), tx); err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	if status, err := m.ensureSpaceOwnerLocked(r.Context(), tx, body.SpaceID, body.OwnerDevice, ownerPub); err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	var spaceOpen, totalOpen int
	if err = tx.QueryRowContext(r.Context(), `SELECT count(*) FROM managed_pairings WHERE space_id=? AND state IN ('open','requested','approved') AND expires_at>?`, body.SpaceID, now.Unix()).Scan(&spaceOpen); err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	if spaceOpen >= m.maxOpenPairingsPerSpace {
		http.Error(w, "too many active pairings for space", http.StatusTooManyRequests)
		return
	}
	if err = tx.QueryRowContext(r.Context(), `SELECT count(*) FROM managed_pairings WHERE state IN ('open','requested','approved') AND expires_at>?`, now.Unix()).Scan(&totalOpen); err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	if totalOpen >= m.maxTotalPairings {
		http.Error(w, "pairing capacity reached", http.StatusInsufficientStorage)
		return
	}
	_, err = tx.ExecContext(r.Context(), `INSERT INTO managed_pairings(code_hash, space_id, owner_device, owner_pub, invitation, state, created_at, expires_at) VALUES(?,?,?,?,?,'open',?,?)`,
		codeHash[:], body.SpaceID, body.OwnerDevice, ownerPub, body.Invitation, now.Unix(), expiresAt)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		Code      string `json:"code"`
		ExpiresAt int64  `json:"expiresAt"`
	}{code, expiresAt})
}

func (m *ManagedRelay) handleLookupPairing(w http.ResponseWriter, r *http.Request) {
	if !m.allowLookupAttempt() {
		http.Error(w, "too many pairing lookup attempts", http.StatusTooManyRequests)
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if !decodeStrictJSON(w, r, 128, &body) {
		return
	}
	_, codeHash, ok := normalizePairingCode(body.Code)
	if !ok {
		m.recordFailedLookup()
		http.Error(w, "invalid pairing code", http.StatusBadRequest)
		return
	}
	tx, err := m.db.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	var state string
	var expiresAt int64
	var invitation []byte
	err = tx.QueryRowContext(r.Context(), `SELECT state, expires_at, invitation FROM managed_pairings WHERE code_hash=?`, codeHash[:]).Scan(&state, &expiresAt, &invitation)
	if errors.Is(err, sql.ErrNoRows) {
		m.recordFailedLookup()
		http.Error(w, "pairing not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	if m.now().Unix() >= expiresAt {
		http.Error(w, "pairing expired", http.StatusGone)
		return
	}
	if state != "open" {
		http.Error(w, "pairing already used", http.StatusConflict)
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		Invitation []byte `json:"invitation"`
		ExpiresAt  int64  `json:"expiresAt"`
	}{invitation, expiresAt})
}

func (m *ManagedRelay) handleSubmitPairingRequest(w http.ResponseWriter, r *http.Request) {
	if !m.allowLookupAttempt() {
		http.Error(w, "too many pairing attempts", http.StatusTooManyRequests)
		return
	}
	var body struct {
		Code            string `json:"code"`
		RecipientDevice string `json:"recipientDevice"`
		RecipientPub    string `json:"recipientPub"`
		Request         []byte `json:"request"`
		Timestamp       int64  `json:"timestamp"`
		Signature       string `json:"signature"`
	}
	if !decodeStrictJSON(w, r, maxPairingRequestBytes+2048, &body) {
		return
	}
	_, codeHash, okCode := normalizePairingCode(body.Code)
	recPub, okPub := decodeHexExact(body.RecipientPub, ed25519.PublicKeySize)
	sig, okSig := decodeHexExact(body.Signature, ed25519.SignatureSize)
	if !okCode || !isLowerHex(body.RecipientDevice, 16) || !okPub || !okSig ||
		len(body.Request) == 0 || len(body.Request) > maxPairingRequestBytes || !m.checkTimestamp(body.Timestamp) {
		http.Error(w, "invalid pairing request", http.StatusBadRequest)
		return
	}
	reqHash := sha256.Sum256(body.Request)
	msg := managedSignMessage(managedRequestDomain, codeHash[:], []byte(body.RecipientDevice), reqHash[:], []byte(strconv.FormatInt(body.Timestamp, 10)))
	if !ed25519.Verify(ed25519.PublicKey(recPub), msg, sig) {
		writeUnauthorized(w)
		return
	}
	tx, err := m.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	var state, ownerDevice string
	var expiresAt int64
	err = tx.QueryRowContext(r.Context(), `SELECT state, owner_device, expires_at FROM managed_pairings WHERE code_hash=?`, codeHash[:]).Scan(&state, &ownerDevice, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		m.recordFailedLookup()
		http.Error(w, "pairing not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	if m.now().Unix() >= expiresAt {
		http.Error(w, "pairing expired", http.StatusGone)
		return
	}
	if state != "open" {
		http.Error(w, "pairing already used", http.StatusConflict)
		return
	}
	if body.RecipientDevice == ownerDevice {
		http.Error(w, "invalid recipient device", http.StatusBadRequest)
		return
	}
	_, err = tx.ExecContext(r.Context(), `UPDATE managed_pairings SET state='requested', recipient_device=?, recipient_pub=?, request_wire=? WHERE code_hash=? AND state='open'`,
		body.RecipientDevice, recPub, body.Request, codeHash[:])
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		Status string `json:"status"`
	}{"requested"})
}

func (m *ManagedRelay) handlePairingStatus(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code        string `json:"code"`
		OwnerDevice string `json:"ownerDevice"`
		Timestamp   int64  `json:"timestamp"`
		Signature   string `json:"signature"`
	}
	if !decodeStrictJSON(w, r, 1024, &body) {
		return
	}
	_, codeHash, okCode := normalizePairingCode(body.Code)
	sig, okSig := decodeHexExact(body.Signature, ed25519.SignatureSize)
	if !okCode || !isLowerHex(body.OwnerDevice, 16) || !okSig || !m.checkTimestamp(body.Timestamp) {
		http.Error(w, "invalid status query", http.StatusBadRequest)
		return
	}
	tx, err := m.db.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	var ownerDevice, state, recipientDevice string
	var ownerPub, reqWire []byte
	var expiresAt int64
	err = tx.QueryRowContext(r.Context(), `SELECT owner_device, owner_pub, state, expires_at, recipient_device, request_wire FROM managed_pairings WHERE code_hash=?`, codeHash[:]).
		Scan(&ownerDevice, &ownerPub, &state, &expiresAt, &recipientDevice, &reqWire)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "pairing not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	msg := managedSignMessage(managedStatusDomain, codeHash[:], []byte(body.OwnerDevice), []byte(strconv.FormatInt(body.Timestamp, 10)))
	if ownerDevice != body.OwnerDevice || !ed25519.Verify(ed25519.PublicKey(ownerPub), msg, sig) {
		writeUnauthorized(w)
		return
	}
	if m.now().Unix() >= expiresAt {
		state = "expired"
		reqWire = nil
	}
	_ = json.NewEncoder(w).Encode(struct {
		State           string `json:"state"`
		ExpiresAt       int64  `json:"expiresAt"`
		RecipientDevice string `json:"recipientDevice,omitempty"`
		Request         []byte `json:"request,omitempty"`
	}{state, expiresAt, recipientDevice, reqWire})
}

func (m *ManagedRelay) handleApprovePairing(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code            string `json:"code"`
		SpaceID         string `json:"spaceID"`
		OwnerDevice     string `json:"ownerDevice"`
		RecipientDevice string `json:"recipientDevice"`
		Answer          []byte `json:"answer"`
		Timestamp       int64  `json:"timestamp"`
		Signature       string `json:"signature"`
	}
	if !decodeStrictJSON(w, r, maxPairingAnswerBytes+4096, &body) {
		return
	}
	_, codeHash, okCode := normalizePairingCode(body.Code)
	sig, okSig := decodeHexExact(body.Signature, ed25519.SignatureSize)
	if !okCode || !isLowerHex(body.SpaceID, 16) || !isLowerHex(body.OwnerDevice, 16) || !isLowerHex(body.RecipientDevice, 16) ||
		!okSig || len(body.Answer) == 0 || len(body.Answer) > maxPairingAnswerBytes || !m.checkTimestamp(body.Timestamp) {
		http.Error(w, "invalid approval", http.StatusBadRequest)
		return
	}
	ownerTok, ownerDigest, err := generateBearerToken()
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	recTok, recDigest, err := generateBearerToken()
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	tx, err := m.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	var spaceID, ownerDevice, recipientDevice, state string
	var ownerPub []byte
	var expiresAt int64
	err = tx.QueryRowContext(r.Context(), `SELECT space_id, owner_device, owner_pub, recipient_device, state, expires_at FROM managed_pairings WHERE code_hash=?`, codeHash[:]).
		Scan(&spaceID, &ownerDevice, &ownerPub, &recipientDevice, &state, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "pairing not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	ansHash := sha256.Sum256(body.Answer)
	msg := managedSignMessage(managedApproveDomain, codeHash[:], []byte(body.SpaceID), []byte(body.OwnerDevice), []byte(body.RecipientDevice), ansHash[:], []byte(strconv.FormatInt(body.Timestamp, 10)))
	if spaceID != body.SpaceID || ownerDevice != body.OwnerDevice || !ed25519.Verify(ed25519.PublicKey(ownerPub), msg, sig) {
		writeUnauthorized(w)
		return
	}
	if m.now().Unix() >= expiresAt {
		http.Error(w, "pairing expired", http.StatusGone)
		return
	}
	if state != "requested" {
		http.Error(w, "pairing is not awaiting approval", http.StatusConflict)
		return
	}
	if recipientDevice != body.RecipientDevice {
		http.Error(w, "recipient device mismatch", http.StatusConflict)
		return
	}
	_, err = tx.ExecContext(r.Context(), `INSERT INTO managed_access(space_id, device, digest, owner) VALUES(?,?,?,1) ON CONFLICT(space_id, device) DO UPDATE SET digest=excluded.digest, owner=1`,
		spaceID, ownerDevice, ownerDigest[:])
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `INSERT INTO managed_access(space_id, device, digest, owner) VALUES(?,?,?,0) ON CONFLICT(space_id, device) DO UPDATE SET digest=excluded.digest, owner=0`,
			spaceID, recipientDevice, recDigest[:])
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `UPDATE managed_pairings SET state='approved', answer_wire=?, recipient_token=? WHERE code_hash=? AND state='requested'`,
			body.Answer, recTok, codeHash[:])
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		OwnerToken string `json:"ownerToken"`
	}{ownerTok})
}

func (m *ManagedRelay) handleClaimPairing(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code            string `json:"code"`
		RecipientDevice string `json:"recipientDevice"`
		Timestamp       int64  `json:"timestamp"`
		Signature       string `json:"signature"`
	}
	if !decodeStrictJSON(w, r, 1024, &body) {
		return
	}
	_, codeHash, okCode := normalizePairingCode(body.Code)
	sig, okSig := decodeHexExact(body.Signature, ed25519.SignatureSize)
	if !okCode || !isLowerHex(body.RecipientDevice, 16) || !okSig || !m.checkTimestamp(body.Timestamp) {
		http.Error(w, "invalid claim request", http.StatusBadRequest)
		return
	}
	tx, err := m.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	var recipientDevice, state, recToken string
	var recPub, answerWire []byte
	var expiresAt int64
	err = tx.QueryRowContext(r.Context(), `SELECT recipient_device, recipient_pub, state, expires_at, answer_wire, recipient_token FROM managed_pairings WHERE code_hash=?`, codeHash[:]).
		Scan(&recipientDevice, &recPub, &state, &expiresAt, &answerWire, &recToken)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "pairing not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	msg := managedSignMessage(managedClaimDomain, codeHash[:], []byte(body.RecipientDevice), []byte(strconv.FormatInt(body.Timestamp, 10)))
	if len(recPub) != ed25519.PublicKeySize || recipientDevice != body.RecipientDevice || !ed25519.Verify(ed25519.PublicKey(recPub), msg, sig) {
		writeUnauthorized(w)
		return
	}
	if m.now().Unix() >= expiresAt {
		http.Error(w, "pairing expired", http.StatusGone)
		return
	}
	if state == "claimed" || state == "cancelled" {
		http.Error(w, "pairing already claimed", http.StatusGone)
		return
	}
	if state != "approved" {
		http.Error(w, "pairing not approved yet", http.StatusConflict)
		return
	}
	_, err = tx.ExecContext(r.Context(), `UPDATE managed_pairings SET state='claimed', request_wire=x'', answer_wire=x'', recipient_token='' WHERE code_hash=? AND state='approved'`, codeHash[:])
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		Answer []byte `json:"answer"`
		Token  string `json:"token"`
	}{answerWire, recToken})
}

func (m *ManagedRelay) handleCancelPairing(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code        string `json:"code"`
		OwnerDevice string `json:"ownerDevice"`
		Timestamp   int64  `json:"timestamp"`
		Signature   string `json:"signature"`
	}
	if !decodeStrictJSON(w, r, 1024, &body) {
		return
	}
	_, codeHash, okCode := normalizePairingCode(body.Code)
	sig, okSig := decodeHexExact(body.Signature, ed25519.SignatureSize)
	if !okCode || !isLowerHex(body.OwnerDevice, 16) || !okSig || !m.checkTimestamp(body.Timestamp) {
		http.Error(w, "invalid cancel request", http.StatusBadRequest)
		return
	}
	tx, err := m.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	var ownerDevice string
	var ownerPub []byte
	err = tx.QueryRowContext(r.Context(), `SELECT owner_device, owner_pub FROM managed_pairings WHERE code_hash=?`, codeHash[:]).Scan(&ownerDevice, &ownerPub)
	if errors.Is(err, sql.ErrNoRows) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	msg := managedSignMessage(managedCancelDomain, codeHash[:], []byte(body.OwnerDevice), []byte(strconv.FormatInt(body.Timestamp, 10)))
	if ownerDevice != body.OwnerDevice || !ed25519.Verify(ed25519.PublicKey(ownerPub), msg, sig) {
		writeUnauthorized(w)
		return
	}
	_, err = tx.ExecContext(r.Context(), `UPDATE managed_pairings SET state='cancelled', request_wire=x'', answer_wire=x'', recipient_token='' WHERE code_hash=?`, codeHash[:])
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleProvisionSpace allows an authenticated space owner (e.g., when switching
// from a private relay to the managed relay) to register their space and receive
// a fresh owner token (plus an optional peer token for the second confirmed device).
func (m *ManagedRelay) handleProvisionSpace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SpaceID     string `json:"spaceID"`
		OwnerDevice string `json:"ownerDevice"`
		OwnerPub    string `json:"ownerPub"`
		PeerDevice  string `json:"peerDevice,omitempty"`
		Timestamp   int64  `json:"timestamp"`
		Signature   string `json:"signature"`
	}
	if !decodeStrictJSON(w, r, 1024, &body) {
		return
	}
	ownerPub, okPub := decodeHexExact(body.OwnerPub, ed25519.PublicKeySize)
	sig, okSig := decodeHexExact(body.Signature, ed25519.SignatureSize)
	if !isLowerHex(body.SpaceID, 16) || !isLowerHex(body.OwnerDevice, 16) || !okPub || !okSig || !m.checkTimestamp(body.Timestamp) {
		http.Error(w, "invalid provision request", http.StatusBadRequest)
		return
	}
	if body.PeerDevice != "" && (!isLowerHex(body.PeerDevice, 16) || body.PeerDevice == body.OwnerDevice) {
		http.Error(w, "invalid peer device", http.StatusBadRequest)
		return
	}
	msg := managedSignMessage(managedProvisionDomain, []byte(body.SpaceID), []byte(body.OwnerDevice), []byte(body.PeerDevice), []byte(strconv.FormatInt(body.Timestamp, 10)))
	if !ed25519.Verify(ed25519.PublicKey(ownerPub), msg, sig) {
		writeUnauthorized(w)
		return
	}
	ownerTok, ownerDigest, err := generateBearerToken()
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	var peerTok string
	var peerDigest [32]byte
	if body.PeerDevice != "" {
		peerTok, peerDigest, err = generateBearerToken()
		if err != nil {
			http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
			return
		}
	}
	tx, err := m.db.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	if status, err := m.ensureSpaceOwnerLocked(r.Context(), tx, body.SpaceID, body.OwnerDevice, ownerPub); err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	_, err = tx.ExecContext(r.Context(), `INSERT INTO managed_access(space_id, device, digest, owner) VALUES(?,?,?,1) ON CONFLICT(space_id, device) DO UPDATE SET digest=excluded.digest, owner=1`,
		body.SpaceID, body.OwnerDevice, ownerDigest[:])
	if err == nil && body.PeerDevice != "" {
		_, err = tx.ExecContext(r.Context(), `INSERT INTO managed_access(space_id, device, digest, owner) VALUES(?,?,?,0) ON CONFLICT(space_id, device) DO UPDATE SET digest=excluded.digest, owner=0`,
			body.SpaceID, body.PeerDevice, peerDigest[:])
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		http.Error(w, "relay unavailable; retry", http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		OwnerToken string `json:"ownerToken"`
		PeerToken  string `json:"peerToken,omitempty"`
	}{ownerTok, peerTok})
}
