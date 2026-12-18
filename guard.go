// Package weblogin logs users in to a web application.
package weblogin

import (
	"cmp"
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

const (
	defaultAttempts = 5
	defaultBlockFor = time.Hour
	retryDelay      = time.Second
)

// Guard blocks an address for a while after too many wrong tries. It is kept in
// memory, so a restart lets everybody in again.
type Guard struct {
	attempts int
	blockFor time.Duration

	lock     sync.Mutex
	failures map[netip.Prefix]failures
}

type failures struct {
	count int
	last  time.Time
}

// NewGuard takes 0 for the default: 5 attempts and a block for an hour.
// -1 attempts means no limit.
func NewGuard(attempts int, blockFor time.Duration) *Guard {
	return &Guard{
		attempts: cmp.Or(attempts, defaultAttempts),
		blockFor: cmp.Or(blockFor, defaultBlockFor),
		failures: map[netip.Prefix]failures{},
	}
}

// Try runs the check of a password or a token, unless the address is blocked.
// Who was wrong waits a moment, and nobody else with them. A check that fails with
// an error has told nothing, so it neither counts nor forgives.
func (g *Guard) Try(address netip.Addr, check func() (bool, error)) (ok bool, blocked time.Duration, err error) {
	ok, blocked, wrong, err := g.count(network(address), check)
	if wrong {
		time.Sleep(retryDelay)
	}

	return ok, blocked, err
}

// count checks one at a time, so parallel requests cannot get more tries than the
// limit allows.
func (g *Guard) count(from netip.Prefix, check func() (bool, error)) (ok bool, blocked time.Duration, wrong bool, err error) {
	g.lock.Lock()
	defer g.lock.Unlock()

	g.forgetOld()

	failed := g.failures[from]
	if g.reached(failed.count) {
		return false, time.Until(failed.last.Add(g.blockFor)), false, nil
	}

	// A good one does not reset the count, or whoever has an account could guess
	// the password of another one between logins to their own.
	ok, err = check()
	if err != nil || ok {
		return ok && err == nil, 0, false, err
	}

	g.failures[from] = failures{count: failed.count + 1, last: time.Now()}
	if g.reached(failed.count + 1) {
		// Logged once, however long the address keeps trying.
		slog.Warn("address blocked", "address", from, "for", g.blockFor)
		return false, g.blockFor, true, nil
	}
	return false, 0, true, nil
}

func (g *Guard) reached(count int) bool {
	return g.attempts > 0 && count >= g.attempts
}

// A block ends, and old mistakes are forgiven, after the same time.
func (g *Guard) forgetOld() {
	for from, failed := range g.failures {
		if time.Since(failed.last) >= g.blockFor {
			delete(g.failures, from)
		}
	}
}

// network is what gets blocked. One IPv6 user usually has a whole /64 of addresses.
func network(address netip.Addr) netip.Prefix {
	address = address.Unmap()

	bits := address.BitLen()
	if address.Is6() {
		bits = 64
	}
	prefix, _ := address.Prefix(bits) // The length always fits the address.

	return prefix
}
