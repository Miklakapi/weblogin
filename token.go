package weblogin

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"strings"
	"time"
)

// Tokens are what the client gets. Each is the ID of the session and a random part.
type Tokens struct {
	Access         string
	AccessExpires  time.Time
	Refresh        string
	RefreshExpires time.Time
}

func newID() string {
	return rand.Text()
}

func newToken(sessionID string) string {
	return sessionID + "." + rand.Text()
}

func sessionID(token string) (string, bool) {
	id, _, ok := strings.Cut(token, ".")
	return id, ok
}

// Tokens are random and long, so a fast hash is enough.
func digest(data []byte) []byte {
	hash := sha256.Sum256(data)
	return hash[:]
}

func same(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
