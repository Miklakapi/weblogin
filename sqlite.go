package weblogin

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"time"
)

//go:embed schema.sql
var schema string

const selectSessions = `SELECT id, user_id, stamp, access, refresh, previous, address, user_agent, created, refreshed, expires FROM weblogin_sessions `

// SQLite keeps the sessions and the second steps in the database of the application.
type SQLite struct {
	db *sql.DB
}

// NewSQLite creates its tables when they are missing. The application opens the
// database, with the driver it likes.
func NewSQLite(db *sql.DB) (SQLite, error) {
	if err := prepare(db); err != nil {
		return SQLite{}, fmt.Errorf("weblogin: %w", err)
	}

	return SQLite{db: db}, nil
}

// prepare also adds the columns that tables from older versions lack.
func prepare(db *sql.DB) error {
	if _, err := db.Exec(schema); err != nil {
		return err
	}

	var hasPrevious bool
	err := db.QueryRow(`SELECT COUNT(*) > 0 FROM pragma_table_info('weblogin_sessions') WHERE name = 'previous'`).Scan(&hasPrevious)
	if err != nil || hasPrevious {
		return err
	}

	_, err = db.Exec(`ALTER TABLE weblogin_sessions ADD COLUMN previous BLOB`)
	return err
}

func (s SQLite) Add(ctx context.Context, session Session) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM weblogin_sessions WHERE expires <= ?`, session.Created.Unix()); err != nil {
		return err
	}

	_, err := s.db.ExecContext(ctx, `INSERT INTO weblogin_sessions
		(id, user_id, stamp, access, refresh, previous, address, user_agent, created, refreshed, expires)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		session.ID, session.UserID, session.Stamp, session.Access, session.Refresh, session.Previous, session.Address, session.UserAgent,
		session.Created.Unix(), session.Refreshed.Unix(), session.Expires.Unix())

	return err
}

func (s SQLite) Session(ctx context.Context, id string) (Session, error) {
	session, err := scanSession(s.db.QueryRowContext(ctx, selectSessions+`WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNoSession
	}

	return session, err
}

func (s SQLite) Sessions(ctx context.Context, userID string) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, selectSessions+`WHERE user_id = ? ORDER BY refreshed DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []Session
	for rows.Next() {
		session, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, session)
	}

	return sessions, rows.Err()
}

func (s SQLite) Rotate(ctx context.Context, session Session, used []byte) (bool, error) {
	result, err := s.db.ExecContext(ctx, `
		UPDATE weblogin_sessions SET access = ?, refresh = ?, previous = ?, address = ?, user_agent = ?, refreshed = ?, expires = ?
		WHERE id = ? AND refresh = ?`,
		session.Access, session.Refresh, session.Previous, session.Address, session.UserAgent, session.Refreshed.Unix(), session.Expires.Unix(),
		session.ID, used)
	if err != nil {
		return false, err
	}

	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (s SQLite) Delete(ctx context.Context, userID, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM weblogin_sessions WHERE user_id = ? AND id = ?`, userID, id)
	return err
}

func (s SQLite) DeleteAll(ctx context.Context, userID, keep string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM weblogin_sessions WHERE user_id = ? AND id != ?`, userID, keep)
	return err
}

func (s SQLite) SetTOTP(ctx context.Context, userID, secret string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO weblogin_totp (user_id, secret) VALUES (?, ?)`, userID, secret)
	return err
}

func (s SQLite) TOTP(ctx context.Context, userID string) (TOTP, error) {
	totp := TOTP{UserID: userID}
	var attempted int64

	err := s.db.QueryRowContext(ctx, `SELECT secret, last_step, attempts, attempted FROM weblogin_totp WHERE user_id = ?`, userID).
		Scan(&totp.Secret, &totp.LastStep, &totp.Attempts, &attempted)
	if errors.Is(err, sql.ErrNoRows) {
		return TOTP{}, ErrNoTOTP
	}
	totp.Attempted = time.Unix(attempted, 0)

	return totp, err
}

func (s SQLite) CountAttempt(ctx context.Context, userID string, limit int, now, since time.Time) (int, error) {
	var attempt int

	err := s.db.QueryRowContext(ctx, `
		UPDATE weblogin_totp SET attempts = CASE WHEN attempted <= ?1 THEN 1 ELSE attempts + 1 END, attempted = ?2
		WHERE user_id = ?3 AND (attempts < ?4 OR attempted <= ?1)
		RETURNING attempts`,
		since.Unix(), now.Unix(), userID, limit).Scan(&attempt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}

	return attempt, err
}

func (s SQLite) ForgetAttempts(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE weblogin_totp SET attempts = 0 WHERE user_id = ?`, userID)
	return err
}

func (s SQLite) UseCode(ctx context.Context, userID string, step int64) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE weblogin_totp SET last_step = ?1, attempts = 0 WHERE user_id = ?2 AND last_step < ?1`, step, userID)
	if err != nil {
		return false, err
	}

	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (s SQLite) DeleteTOTP(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM weblogin_totp WHERE user_id = ?`, userID)
	return err
}

func scanSession(row interface{ Scan(...any) error }) (Session, error) {
	var session Session
	var created, refreshed, expires int64

	err := row.Scan(&session.ID, &session.UserID, &session.Stamp, &session.Access, &session.Refresh, &session.Previous,
		&session.Address, &session.UserAgent, &created, &refreshed, &expires)

	session.Created = time.Unix(created, 0)
	session.Refreshed = time.Unix(refreshed, 0)
	session.Expires = time.Unix(expires, 0)

	return session, err
}
