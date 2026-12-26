package weblogin

import (
	"context"
	"errors"
	"time"
)

var ErrNoTOTP = errors.New("no second step")

// TOTP is the second step of one user's login. The secret is kept as it is, as
// the codes cannot be checked without it.
type TOTP struct {
	UserID string
	Secret string

	LastStep int64 // Of the code used last. 0 until the first one.

	Attempts  int       // Codes tried since the last good one.
	Attempted time.Time // The last of those tries.
}

// Enabled is true once a code has proved that the user has the secret.
func (t TOTP) Enabled() bool {
	return t.LastStep > 0
}

// TOTPStore keeps the second steps.
type TOTPStore interface {
	// SetTOTP saves a new secret, in place of any other one of the user.
	SetTOTP(ctx context.Context, userID, secret string) error

	// TOTP returns ErrNoTOTP when the user has no secret.
	TOTP(ctx context.Context, userID string) (TOTP, error)

	// CountAttempt counts a try and returns its number, or 0 when there were
	// limit of them already. Tries are forgotten when the last one is not after
	// since. It comes before the check of the code, so parallel requests cannot
	// get more tries.
	CountAttempt(ctx context.Context, userID string, limit int, now, since time.Time) (int, error)

	// ForgetAttempts lets the user try again.
	ForgetAttempts(ctx context.Context, userID string) error

	// UseCode takes the step of a good code and forgets the attempts. It is false
	// when this code or a later one was used before.
	UseCode(ctx context.Context, userID string, step int64) (bool, error)

	// DeleteTOTP removes the secret of the user.
	DeleteTOTP(ctx context.Context, userID string) error
}
