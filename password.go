package weblogin

import (
	"crypto/rand"
	"errors"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

const minPassword = 8

var (
	ErrPasswordTooShort = errors.New("the password needs at least 8 characters")
	ErrPasswordTooLong  = errors.New("the password is too long")
)

// HashPassword hashes a new password. It is slow on purpose, so make sure first
// that the password is going to be saved.
func HashPassword(password string) ([]byte, error) {
	if len(password) < minPassword {
		return nil, ErrPasswordTooShort
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if errors.Is(err, bcrypt.ErrPasswordTooLong) {
		return nil, ErrPasswordTooLong
	}

	return hash, err
}

// The hash checked when there is none to check.
var decoy = sync.OnceValue(func() []byte {
	hash, _ := bcrypt.GenerateFromPassword([]byte(rand.Text()), bcrypt.DefaultCost) // It fits.
	return hash
})

// CheckPassword tells whether the password has this hash. An empty hash, of a user
// who cannot log in, takes as long, so the time does not tell who exists.
func CheckPassword(hash []byte, password string) bool {
	if len(hash) == 0 {
		_ = bcrypt.CompareHashAndPassword(decoy(), []byte(password))
		return false
	}

	return bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil
}
