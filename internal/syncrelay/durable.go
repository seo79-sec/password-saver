package syncrelay

import (
	"context"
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

	_ "github.com/ncruces/go-sqlite3/driver"
)

// Durable is one private relay space. The opaque log and token hashes share
// SQLite transactions. No token, key, envelope or URL is written to a log.
type Durable struct{ db *sql.DB }

func OpenDurable(path string) (*Durable, error) {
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
	var applicationID int
	err = tx.QueryRow(`PRAGMA application_id`).Scan(&applicationID)
	if err == nil && applicationID == 0 {
		var count int
		err = tx.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'`).Scan(&count)
		if err == nil && count != 0 {
			err = errors.New("relay refuses an unrecognized database")
		}
		if err == nil {
			_, err = tx.Exec(`PRAGMA application_id=0x5053524c;
CREATE TABLE relay_meta (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL CHECK(version=1));
INSERT OR IGNORE INTO relay_meta VALUES(1,1);
CREATE TABLE IF NOT EXISTS relay_access (device TEXT PRIMARY KEY, digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32), owner INTEGER NOT NULL CHECK(owner IN(0,1))) STRICT;
CREATE TABLE IF NOT EXISTS relay_envelopes (cursor INTEGER PRIMARY KEY, wire BLOB NOT NULL UNIQUE CHECK(length(wire) BETWEEN 1 AND 65792)) STRICT;
CREATE TABLE IF NOT EXISTS relay_retirements (id TEXT PRIMARY KEY, device TEXT NOT NULL, digest BLOB NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS relay_archive (retirement TEXT NOT NULL, cursor INTEGER NOT NULL, wire BLOB NOT NULL, PRIMARY KEY(retirement,cursor)) STRICT;`)
		}
	} else if err == nil && applicationID != 0x5053524c {
		err = errors.New("unsupported relay database")
	}
	if err == nil {
		var version int
		err = tx.QueryRow(`SELECT version FROM relay_meta WHERE id=1`).Scan(&version)
		if err == nil && version != 1 {
			err = errors.New("unsupported relay database version")
		}
	}
	if err == nil {
		var count int
		err = tx.QueryRow(`SELECT (SELECT count(*) FROM relay_access)+(SELECT count(*) FROM relay_envelopes)+(SELECT count(*) FROM relay_retirements)+(SELECT count(*) FROM relay_archive)`).Scan(&count)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err == nil {
		_, err = db.Exec(`PRAGMA journal_mode=DELETE`)
	}
	if err != nil {
		tx.Rollback()
		db.Close()
		return nil, err
	}
	return &Durable{db: db}, nil
}
func (d *Durable) Close() error { return d.db.Close() }

// Grant is a local administrative command. Raw tokens belong in protected
// files, never command-line arguments. Grants survive process restart.
func (d *Durable) Grant(ctx context.Context, id string, raw []byte, owner bool) error {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 16 || hex.EncodeToString(b) != id || id == strings.Repeat("0", 32) || len(raw) != 32 {
		return errors.New("invalid device ID or token")
	}
	h := sha256.Sum256(raw)
	_, err = d.db.ExecContext(ctx, `INSERT INTO relay_access(device,digest,owner) VALUES(?,?,?) ON CONFLICT(device) DO UPDATE SET digest=excluded.digest,owner=excluded.owner`, id, h[:], owner)
	return err
}
func (d *Durable) Revoke(ctx context.Context, id string) error {
	_, err := d.db.ExecContext(ctx, `DELETE FROM relay_access WHERE device=? AND owner=0`, id)
	return err
}

func isLowerHex(value string, byteLen int) bool {
	if len(value) != byteLen*2 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == byteLen && hex.EncodeToString(decoded) == value
}

func (d *Durable) lookupAccess(ctx context.Context, digest [32]byte) (owner bool, status int) {
	err := d.db.QueryRowContext(ctx, `SELECT owner FROM relay_access WHERE digest=?`, digest[:]).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return false, http.StatusUnauthorized
	}
	if err != nil {
		return false, http.StatusServiceUnavailable
	}
	return owner, http.StatusOK
}

func (d *Durable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		http.Error(w, "TLS required", 403)
		return
	}
	digest, ok := bearerTokenHash(r.Header.Values("Authorization"))
	if !ok {
		writeUnauthorized(w)
		return
	}
	// Reject unauthenticated tokens before reading request bodies, without holding
	// a SQLite transaction open across network I/O. Every branch re-checks access
	// inside its own SQLite transaction so revocation stays strictly atomic.
	owner, status := d.lookupAccess(r.Context(), digest)
	if status == http.StatusUnauthorized {
		writeUnauthorized(w)
		return
	}
	if status != http.StatusOK {
		http.Error(w, "relay unavailable; retry", 503)
		return
	}
	if r.URL.Path == "/v1/revoke" && r.Method == http.MethodPost && owner {
		var body struct {
			Device     string `json:"device"`
			Transition string `json:"transition"`
			NextHash   string `json:"nextHash"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 320))
		dec.DisallowUnknownFields()
		if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || !isLowerHex(body.Device, 16) || !isLowerHex(body.Transition, 32) {
			http.Error(w, "invalid device", 400)
			return
		}
		next, e := hex.DecodeString(body.NextHash)
		if e != nil || len(next) != 32 || hex.EncodeToString(next) != body.NextHash {
			http.Error(w, "invalid next token hash", 400)
			return
		}
		tx, err := d.db.BeginTx(r.Context(), nil)
		if err != nil {
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		defer tx.Rollback()
		var txOwner bool
		if err = tx.QueryRowContext(r.Context(), `SELECT owner FROM relay_access WHERE digest=?`, digest[:]).Scan(&txOwner); errors.Is(err, sql.ErrNoRows) || (err == nil && !txOwner) {
			writeUnauthorized(w)
			return
		} else if err != nil {
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		var savedDevice string
		var savedHash []byte
		err = tx.QueryRowContext(r.Context(), `SELECT device,digest FROM relay_retirements WHERE id=?`, body.Transition).Scan(&savedDevice, &savedHash)
		if err == nil {
			if savedDevice != body.Device || hex.EncodeToString(savedHash) != body.NextHash {
				http.Error(w, "retirement changed", 409)
				return
			}
			_ = tx.Rollback()
			w.WriteHeader(204)
			return
		}
		if !errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		result, e := tx.ExecContext(r.Context(), `DELETE FROM relay_access WHERE device=? AND owner=0`, body.Device)
		if e != nil {
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		count, _ := result.RowsAffected()
		if count != 1 {
			http.Error(w, "device is not a recipient", 409)
			return
		}
		_, err = tx.ExecContext(r.Context(), `INSERT INTO relay_archive SELECT ?,cursor,wire FROM relay_envelopes`, body.Transition)
		if err == nil {
			_, err = tx.ExecContext(r.Context(), `DELETE FROM relay_envelopes`)
		}
		// Invalidate both old tokens before starting the successor log.
		if err == nil {
			_, err = tx.ExecContext(r.Context(), `UPDATE relay_access SET digest=? WHERE digest=? AND owner=1`, next, digest[:])
		}
		if err == nil {
			_, err = tx.ExecContext(r.Context(), `INSERT INTO relay_retirements VALUES(?,?,?)`, body.Transition, body.Device, next)
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		w.WriteHeader(204)
		return
	}
	if r.URL.Path != envelopesPath || r.URL.RawQuery != "" && r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodPost:
		wire, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxEnvelopeSize))
		if readErr != nil || len(wire) == 0 {
			http.Error(w, "invalid envelope", 400)
			return
		}
		tx, err := d.db.BeginTx(r.Context(), nil)
		if err != nil {
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		defer tx.Rollback()
		var txOwner bool
		if err = tx.QueryRowContext(r.Context(), `SELECT owner FROM relay_access WHERE digest=?`, digest[:]).Scan(&txOwner); errors.Is(err, sql.ErrNoRows) {
			writeUnauthorized(w)
			return
		} else if err != nil {
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		var cursor uint64
		err = tx.QueryRowContext(r.Context(), `SELECT cursor FROM relay_envelopes WHERE wire=?`, wire).Scan(&cursor)
		if errors.Is(err, sql.ErrNoRows) {
			var count, size int
			err = tx.QueryRowContext(r.Context(), `SELECT count(*),coalesce(sum(length(wire)),0) FROM relay_envelopes`).Scan(&count, &size)
			if err == nil && (count >= 4096 || size+len(wire) > 4<<20) {
				http.Error(w, "relay quota exceeded", 507)
				return
			}
			if err == nil {
				cursor = uint64(count + 1)
				_, err = tx.ExecContext(r.Context(), `INSERT INTO relay_envelopes VALUES(?,?)`, cursor, wire)
			}
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		json.NewEncoder(w).Encode(struct {
			Cursor uint64 `json:"cursor"`
		}{cursor})
	case http.MethodGet:
		query, e := url.ParseQuery(r.URL.RawQuery)
		after, e1 := strconv.ParseUint(query.Get("after"), 10, 64)
		limit, e2 := strconv.Atoi(query.Get("limit"))
		if e != nil || e1 != nil || e2 != nil || len(query) != 2 || len(query["after"]) != 1 || len(query["limit"]) != 1 || limit < 1 || limit > MaxPageSize {
			http.Error(w, "invalid cursor", 400)
			return
		}
		tx, err := d.db.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		var txOwner bool
		if err = tx.QueryRowContext(r.Context(), `SELECT owner FROM relay_access WHERE digest=?`, digest[:]).Scan(&txOwner); errors.Is(err, sql.ErrNoRows) {
			_ = tx.Rollback()
			writeUnauthorized(w)
			return
		} else if err != nil {
			_ = tx.Rollback()
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		var last uint64
		if tx.QueryRowContext(r.Context(), `SELECT coalesce(max(cursor),0) FROM relay_envelopes`).Scan(&last) != nil || after > last {
			_ = tx.Rollback()
			http.Error(w, "invalid cursor", 400)
			return
		}
		rows, e := tx.QueryContext(r.Context(), `SELECT cursor,wire FROM relay_envelopes WHERE cursor>? ORDER BY cursor LIMIT ?`, after, limit)
		if e != nil {
			_ = tx.Rollback()
			http.Error(w, "relay unavailable; retry", 503)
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
			if e = rows.Scan(&c, &wire); e != nil {
				break
			}
			entries = append(entries, entry{c, base64.StdEncoding.EncodeToString(wire)})
			next = c
		}
		e = errors.Join(e, rows.Err(), rows.Close())
		_ = tx.Rollback()
		if e != nil {
			http.Error(w, "relay unavailable; retry", 503)
			return
		}
		json.NewEncoder(w).Encode(struct {
			Entries []entry `json:"entries"`
			Next    uint64  `json:"next"`
		}{entries, next})
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", 405)
	}
}
