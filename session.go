package weblogin

import (
	"context"
	"errors"
	"time"
)

var ErrNoSession = errors.New("no such session")

// Session is one login on one device. Its tokens and the stamp of the account are
// kept only as hashes, so a stolen database lets nobody in.
type Session struct {
	ID     string
	UserID string
	Stamp  []byte // Of the account when it logged in.

	Access   []byte
	Refresh  []byte
	Previous []byte // The refresh token before the last rotation. Empty until the first.

	Address   string
	UserAgent string

	Created   time.Time
	Refreshed time.Time // The last time the tokens changed.
	Expires   time.Time // Unless the tokens change before.
}

// Store keeps the sessions and the second steps. NewSQLite gives one, other
// databases need their own.
type Store interface {
	TOTPStore

	// Add saves a new session. It may remove the ones that have expired.
	Add(ctx context.Context, session Session) error

	// Session returns ErrNoSession when there is none with this ID.
	Session(ctx context.Context, id string) (Session, error)

	// Sessions are those of the user, the last refreshed first.
	Sessions(ctx context.Context, userID string) ([]Session, error)

	// Rotate saves the new tokens of a session, but only while its refresh token is
	// still the used one. So of parallel requests with one token, one succeeds.
	Rotate(ctx context.Context, session Session, used []byte) (bool, error)

	// Delete removes a session of this user, not of anybody else.
	Delete(ctx context.Context, userID, id string) error

	// DeleteAll removes the sessions of the user, except the one to keep.
	// An empty keep removes every one.
	DeleteAll(ctx context.Context, userID, keep string) error
}
