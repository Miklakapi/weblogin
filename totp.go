package weblogin

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const (
	codePeriod = 30 * time.Second

	// Codes of the steps next to the current one are taken too, as the clock of the
	// phone may differ a little.
	codeSkew = 1
)

var (
	ErrNoTOTP       = errors.New("no second step")
	ErrCodeRequired = errors.New("code required")
	ErrTOTPEnabled  = errors.New("the second step is already enabled")
	ErrWrongCode    = errors.New("wrong code")
	ErrCodesBlocked = errors.New("too many wrong codes, try again later")
)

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

// NewTOTP gives the user a secret to add to an authenticator app. It is not asked
// for at login until EnableTOTP gets a code of it.
func (a Auth) NewTOTP(ctx context.Context, userID, application, username string) (*otp.Key, error) {
	enabled, err := a.TOTPEnabled(ctx, userID)
	if err != nil {
		return nil, err
	}
	if enabled {
		return nil, ErrTOTPEnabled
	}

	key, err := totp.Generate(totp.GenerateOpts{Issuer: application, AccountName: username})
	if err != nil {
		return nil, err
	}

	return key, a.store.SetTOTP(ctx, userID, key.Secret())
}

// EnableTOTP turns the second step on with its first code, and logs out every
// device except the one to keep.
func (a Auth) EnableTOTP(ctx context.Context, userID, code, keep string) error {
	enabled, err := a.TOTPEnabled(ctx, userID)
	if err != nil {
		return err
	}
	if enabled {
		return ErrTOTPEnabled
	}
	if err := a.CheckCode(ctx, userID, code); err != nil {
		return err
	}
	slog.Info("second step enabled", "user", userID)

	return a.EndOthers(ctx, userID, keep)
}

// TOTPEnabled tells whether the user has to give a code to log in.
func (a Auth) TOTPEnabled(ctx context.Context, userID string) (bool, error) {
	secret, err := a.store.TOTP(ctx, userID)
	if errors.Is(err, ErrNoTOTP) {
		return false, nil
	}

	return secret.Enabled(), err
}

// CheckCode takes each code once. After too many wrong ones it takes none for a
// while, so call it only for who has already given the right password.
func (a Auth) CheckCode(ctx context.Context, userID, code string) error {
	secret, err := a.store.TOTP(ctx, userID)
	if err != nil {
		return err
	}

	now := time.Now()
	attempt, err := a.store.CountAttempt(ctx, userID, defaultAttempts, now, now.Add(-defaultBlockFor))
	if err != nil {
		return err
	}
	if attempt == 0 {
		return ErrCodesBlocked
	}

	if step, ok := stepOf(code, secret.Secret, now); ok {
		used, err := a.store.UseCode(ctx, userID, step)
		if err != nil || used {
			return err
		}
	}

	if attempt == defaultAttempts {
		// Somebody knows the password.
		slog.Warn("too many wrong codes, second step blocked", "user", userID, "for", defaultBlockFor)
	}

	return ErrWrongCode
}

// DisableTOTP turns the second step off without asking for anything.
func (a Auth) DisableTOTP(ctx context.Context, userID string) error {
	if err := a.store.DeleteTOTP(ctx, userID); err != nil {
		return err
	}
	slog.Info("second step disabled", "user", userID)

	return nil
}

// UnlockTOTP ends the block after wrong codes.
func (a Auth) UnlockTOTP(ctx context.Context, userID string) error {
	return a.store.ForgetAttempts(ctx, userID)
}

// stepOf tells which period of time the code is of.
func stepOf(code, secret string, now time.Time) (int64, bool) {
	for skew := -codeSkew; skew <= codeSkew; skew++ {
		at := now.Add(time.Duration(skew) * codePeriod)

		expected, err := totp.GenerateCode(secret, at)
		if err == nil && same([]byte(code), []byte(expected)) {
			return at.Unix() / int64(codePeriod.Seconds()), true
		}
	}

	return 0, false
}
