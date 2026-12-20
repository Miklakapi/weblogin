package weblogin

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"
)

const (
	defaultAccess = 15 * time.Minute
	defaultIdle   = 30 * 24 * time.Hour
	defaultMax    = 180 * 24 * time.Hour

	// How long a used refresh token is only refused. Two tabs may refresh at once.
	grace = 10 * time.Second

	maxUserAgent = 256
)

var ErrLoginRequired = errors.New("login required")

// Accounts is what the application knows about its users.
type Accounts interface {
	// Check tells whose the username and password are.
	Check(ctx context.Context, username, password string) (userID string, ok bool, err error)

	// Stamp is something that changes with the password, such as its hash. A change
	// ends the sessions of the user. It is empty when the user cannot log in.
	Stamp(ctx context.Context, userID string) ([]byte, error)
}

// Lifetimes are how long a login lasts. 0 means the default.
type Lifetimes struct {
	Access time.Duration // Of an access token. Default 15 minutes.
	Idle   time.Duration // Of a session that is not used. Default 30 days.
	Max    time.Duration // Of a session, however much it is used. Default 180 days.
}

// Client is the device that asks.
type Client struct {
	Address   string
	UserAgent string
}

// Auth starts, checks and ends sessions.
type Auth struct {
	store     Store
	accounts  Accounts
	lifetimes Lifetimes
}

func New(store Store, accounts Accounts, lifetimes Lifetimes) Auth {
	lifetimes.Access = cmp.Or(lifetimes.Access, defaultAccess)
	lifetimes.Idle = cmp.Or(lifetimes.Idle, defaultIdle)
	lifetimes.Max = cmp.Or(lifetimes.Max, defaultMax)

	return Auth{store: store, accounts: accounts, lifetimes: lifetimes}
}

// Start logs in a user whose password has been checked.
func (a Auth) Start(ctx context.Context, userID string, client Client) (Tokens, error) {
	stamp, err := a.accounts.Stamp(ctx, userID)
	if err != nil {
		return Tokens{}, err
	}
	if len(stamp) == 0 {
		return Tokens{}, ErrLoginRequired
	}

	now := time.Now()
	session, tokens := a.issue(Session{ID: newID(), UserID: userID, Stamp: digest(stamp), Created: now}, client, now)

	return tokens, a.store.Add(ctx, session)
}

// Authenticate tells whose the access token is.
func (a Auth) Authenticate(ctx context.Context, access string) (Session, error) {
	session, hash, err := a.find(ctx, access)
	if err != nil {
		return Session{}, err
	}
	if !same(hash, session.Access) || time.Since(session.Refreshed) >= a.lifetimes.Access {
		return Session{}, ErrLoginRequired
	}

	return session, nil
}

// Active tells whether the session has not ended since it was authenticated, for
// answers that last long, such as a stream of events.
func (a Auth) Active(ctx context.Context, session Session) (bool, error) {
	now, err := a.store.Session(ctx, session.ID)
	if errors.Is(err, ErrNoSession) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	stamp, err := a.accounts.Stamp(ctx, now.UserID)

	return err == nil && live(now, stamp), err
}

// Refresh trades the refresh token for a new pair, and the old pair stops working.
func (a Auth) Refresh(ctx context.Context, refresh string, client Client) (Tokens, error) {
	session, used, err := a.find(ctx, refresh)
	if err != nil {
		return Tokens{}, err
	}
	if !same(used, session.Refresh) {
		return Tokens{}, a.refuseUsed(ctx, session, used)
	}

	next, tokens := a.issue(session, client, time.Now())

	rotated, err := a.store.Rotate(ctx, next, used)
	if err != nil {
		return Tokens{}, err
	}
	if !rotated {
		return Tokens{}, ErrLoginRequired // Another request was first.
	}

	return tokens, nil
}

// LogOut ends the session of the refresh token. One that is already over is no error.
func (a Auth) LogOut(ctx context.Context, refresh string) error {
	session, hash, err := a.find(ctx, refresh)
	if errors.Is(err, ErrLoginRequired) {
		return nil
	}
	if err != nil || !same(hash, session.Refresh) {
		return err
	}

	return a.store.Delete(ctx, session.UserID, session.ID)
}

// Sessions are the ones of the user that still work.
func (a Auth) Sessions(ctx context.Context, userID string) ([]Session, error) {
	sessions, err := a.store.Sessions(ctx, userID)
	if err != nil {
		return nil, err
	}
	stamp, err := a.accounts.Stamp(ctx, userID)
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(sessions, func(s Session) bool { return !live(s, stamp) }), nil
}

// End logs out one device of the user.
func (a Auth) End(ctx context.Context, userID, sessionID string) error {
	return a.store.Delete(ctx, userID, sessionID)
}

// EndOthers logs out every device of the user except the one to keep.
// An empty keep logs out all of them.
func (a Auth) EndOthers(ctx context.Context, userID, keep string) error {
	return a.store.DeleteAll(ctx, userID, keep)
}

// issue gives the session new tokens.
func (a Auth) issue(session Session, client Client, now time.Time) (Session, Tokens) {
	session.Address = client.Address
	session.UserAgent = client.UserAgent[:min(len(client.UserAgent), maxUserAgent)]
	session.Refreshed = now
	session.Expires = earlier(now.Add(a.lifetimes.Idle), session.Created.Add(a.lifetimes.Max))

	tokens := Tokens{
		Access:         newToken(session.ID),
		AccessExpires:  now.Add(a.lifetimes.Access),
		Refresh:        newToken(session.ID),
		RefreshExpires: session.Expires,
	}
	session.Access = digest([]byte(tokens.Access))
	session.Previous = session.Refresh
	session.Refresh = digest([]byte(tokens.Refresh))

	return session, tokens
}

// find returns the live session a token names, and the hash of the token. The
// caller still has to compare it.
func (a Auth) find(ctx context.Context, token string) (Session, []byte, error) {
	id, ok := sessionID(token)
	if !ok {
		return Session{}, nil, ErrLoginRequired
	}
	session, err := a.store.Session(ctx, id)
	if errors.Is(err, ErrNoSession) {
		return Session{}, nil, ErrLoginRequired
	}
	if err != nil {
		return Session{}, nil, err
	}

	stamp, err := a.accounts.Stamp(ctx, session.UserID)
	if err != nil {
		return Session{}, nil, err
	}
	if !live(session, stamp) {
		return Session{}, nil, ErrLoginRequired
	}

	return session, digest([]byte(token)), nil
}

// The previous refresh token, used again long after, was copied by somebody. It is
// not known who has the newer one, so nobody keeps the session. Any other token is
// only refused: it may be an older one, or made up by somebody who knows the ID.
func (a Auth) refuseUsed(ctx context.Context, session Session, used []byte) error {
	if !same(used, session.Previous) || time.Since(session.Refreshed) < grace {
		return ErrLoginRequired
	}

	slog.Warn("refresh token used again, session ended", "user", session.UserID, "address", session.Address)
	if err := a.store.Delete(ctx, session.UserID, session.ID); err != nil {
		return err
	}

	return ErrLoginRequired
}

func live(session Session, stamp []byte) bool {
	return time.Now().Before(session.Expires) && len(stamp) > 0 && same(digest(stamp), session.Stamp)
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
