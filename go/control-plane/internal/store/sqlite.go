package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver: no cgo, so it cross-builds into the farm image

	"redroid-farm/control-plane/internal/domain"
)

// schema is applied on open; every statement is idempotent so a restart is a
// no-op and an old database is upgraded in place.
const schema = `
CREATE TABLE IF NOT EXISTS slots (
    id          TEXT PRIMARY KEY,
    account     TEXT NOT NULL,
    clone       TEXT NOT NULL DEFAULT '',
    full_name   TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    done        INTEGER NOT NULL DEFAULT 0,
    done_at     INTEGER,
    hold        INTEGER NOT NULL DEFAULT 0,
    link        TEXT NOT NULL DEFAULT '',
    missing     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS slots_by_account ON slots (account);
CREATE INDEX IF NOT EXISTS slots_by_created ON slots (created_at, id);

CREATE TABLE IF NOT EXISTS issued_names (
    name TEXT PRIMARY KEY
);
`

// SQLite is the durable Store.
//
// One process owns the file: the control plane is a single writer, and SQLite's
// WAL gives it crash safety without a server. When the queue moves behind several
// replicas this becomes Postgres, not a second SQLite.
type SQLite struct {
	db *sql.DB
}

// OpenSQLite opens (and migrates) the queue database.
//
// `path` is a filesystem path; `:memory:` is accepted for tests.
func OpenSQLite(path string) (*SQLite, error) {
	dsn := path
	if path != ":memory:" {
		dsn = "file:" + path + "?_pragma=busy_timeout(5000)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}

	// A single connection keeps writes serialised and avoids SQLITE_BUSY on a
	// single-writer workload; reads are cheap enough at this scale.
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)

	if _, err := db.Exec("PRAGMA journal_mode=WAL;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable WAL: %w", err)
	}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}

	return &SQLite{db: db}, nil
}

// Close releases the database handle.
func (s *SQLite) Close() error {
	return s.db.Close()
}

// Slots returns the queue ordered by creation time then id.
func (s *SQLite) Slots(ctx context.Context) ([]domain.Slot, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT id, account, clone, full_name, created_at, done, done_at, hold, link, missing
        FROM slots
        ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("select slots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var slots []domain.Slot
	for rows.Next() {
		slot, err := scanSlot(rows)
		if err != nil {
			return nil, err
		}
		slots = append(slots, slot)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate slots: %w", err)
	}
	return slots, nil
}

// Slot returns one slot; ErrNotFound when unknown.
func (s *SQLite) Slot(ctx context.Context, id domain.SlotID) (domain.Slot, error) {
	row := s.db.QueryRowContext(ctx, `
        SELECT id, account, clone, full_name, created_at, done, done_at, hold, link, missing
        FROM slots WHERE id = ?`, string(id))

	slot, err := scanSlot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Slot{}, ErrNotFound
	}
	if err != nil {
		return domain.Slot{}, err
	}
	return slot, nil
}

// UpsertSlot inserts or replaces one slot.
func (s *SQLite) UpsertSlot(ctx context.Context, slot domain.Slot) error {
	if err := slot.Validate(); err != nil {
		return err
	}

	var doneAt any
	if slot.DoneAt != nil {
		doneAt = slot.DoneAt.Unix()
	}

	_, err := s.db.ExecContext(ctx, `
        INSERT INTO slots (id, account, clone, full_name, created_at, done, done_at, hold, link, missing)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            account   = excluded.account,
            clone     = excluded.clone,
            full_name = excluded.full_name,
            created_at= excluded.created_at,
            done      = excluded.done,
            done_at   = excluded.done_at,
            hold      = excluded.hold,
            link      = excluded.link,
            missing   = excluded.missing`,
		string(slot.ID),
		string(slot.Account),
		slot.Clone,
		slot.FullName,
		slot.CreatedAt.Unix(),
		boolToInt(slot.Done),
		doneAt,
		boolToInt(slot.Hold),
		slot.Link,
		boolToInt(slot.Missing),
	)
	if err != nil {
		return fmt.Errorf("upsert slot %s: %w", slot.ID, err)
	}
	return nil
}

// ReserveName claims a name atomically via the primary key.
func (s *SQLite) ReserveName(ctx context.Context, name string) (bool, error) {
	key := normalise(name)
	if key == "" {
		return false, nil
	}

	result, err := s.db.ExecContext(ctx,
		`INSERT INTO issued_names (name) VALUES (?) ON CONFLICT(name) DO NOTHING`, key)
	if err != nil {
		return false, fmt.Errorf("reserve name: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("reserve name result: %w", err)
	}
	return affected == 1, nil
}

// IssuedNames returns every issued name, sorted.
func (s *SQLite) IssuedNames(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM issued_names ORDER BY name ASC`)
	if err != nil {
		return nil, fmt.Errorf("select names: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan name: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate names: %w", err)
	}
	return names, nil
}

// rowScanner is satisfied by both *sql.Row and *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanSlot(row rowScanner) (domain.Slot, error) {
	var (
		slot      domain.Slot
		id        string
		account   string
		createdAt int64
		done      int
		doneAt    sql.NullInt64
		hold      int
		missing   int
	)

	if err := row.Scan(
		&id, &account, &slot.Clone, &slot.FullName, &createdAt, &done, &doneAt, &hold, &slot.Link, &missing,
	); err != nil {
		return domain.Slot{}, err
	}

	slot.ID = domain.SlotID(id)
	slot.Account = domain.AccountID(account)
	slot.CreatedAt = time.Unix(createdAt, 0).UTC()
	slot.Done = done != 0
	slot.Hold = hold != 0
	slot.Missing = missing != 0
	if doneAt.Valid {
		stamp := time.Unix(doneAt.Int64, 0).UTC()
		slot.DoneAt = &stamp
	}
	return slot, nil
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
