// Package weblogin logs users in to a web application.
package weblogin

import (
	"cmp"
	"log/slog"
	"net/netip"
	"runtime"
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

	// Checks of passwords are slow on purpose, and a flood of them from many
	// addresses must not take the whole processor.
	running chan struct{}

	lock    sync.Mutex // Guards the sources and their failures.
	sources map[netip.Prefix]*source
}

// source is one address that tries.
type source struct {
	checking sync.Mutex // Its tries wait in one line.
	users    int        // Tries that are using it now.

	failures int
	last     time.Time // The last failure.
}

// NewGuard takes 0 for the default: 5 attempts and a block for an hour.
// -1 attempts means no limit.
func NewGuard(attempts int, blockFor time.Duration) *Guard {
	return &Guard{
		attempts: cmp.Or(attempts, defaultAttempts),
		blockFor: cmp.Or(blockFor, defaultBlockFor),
		running:  make(chan struct{}, max(2, runtime.NumCPU()/2)),
		sources:  map[netip.Prefix]*source{},
	}
}

// Try runs the check of a password or a token, unless the address is blocked.
// Who was wrong waits a moment, and nobody else with them. A check that fails with
// an error has told nothing, so it neither counts nor forgives.
func (g *Guard) Try(address netip.Addr, check func() (bool, error)) (ok bool, blocked time.Duration, err error) {
	from := network(address)

	s := g.enter(from)
	ok, blocked, wrong, err := g.count(from, s, check)
	g.leave(from, s)

	if wrong {
		time.Sleep(retryDelay)
	}

	return ok, blocked, err
}

// count checks one at a time for an address, so parallel requests cannot get more
// tries than the limit allows.
func (g *Guard) count(from netip.Prefix, s *source, check func() (bool, error)) (ok bool, blocked time.Duration, wrong bool, err error) {
	s.checking.Lock()
	defer s.checking.Unlock()

	if blocked = g.blocked(s); blocked > 0 {
		return false, blocked, false, nil
	}

	// A good one does not reset the count, or whoever has an account could guess
	// the password of another one between logins to their own.
	ok, err = g.run(check)
	if err != nil || ok {
		return ok && err == nil, 0, false, err
	}

	if g.reached(g.fail(s)) {
		// Logged once, however long the address keeps trying.
		slog.Warn("address blocked", "address", from, "for", g.blockFor)
		return false, g.blockFor, true, nil
	}
	return false, 0, true, nil
}

func (g *Guard) run(check func() (bool, error)) (bool, error) {
	g.running <- struct{}{}
	defer func() { <-g.running }()

	return check()
}

func (g *Guard) enter(from netip.Prefix) *source {
	g.lock.Lock()
	defer g.lock.Unlock()

	s, known := g.sources[from]
	if !known {
		s = &source{}
		g.sources[from] = s
	}
	s.users++

	return s
}

// leave drops a source there is nothing to remember about.
func (g *Guard) leave(from netip.Prefix, s *source) {
	g.lock.Lock()
	defer g.lock.Unlock()

	s.users--
	if s.users == 0 && s.failures == 0 {
		delete(g.sources, from)
	}
}

// blocked is how much longer the source has to wait.
func (g *Guard) blocked(s *source) time.Duration {
	g.lock.Lock()
	defer g.lock.Unlock()

	g.forgetOld()

	if !g.reached(s.failures) {
		return 0
	}
	return time.Until(s.last.Add(g.blockFor))
}

func (g *Guard) fail(s *source) (failures int) {
	g.lock.Lock()
	defer g.lock.Unlock()

	s.failures++
	s.last = time.Now()

	return s.failures
}

func (g *Guard) reached(failures int) bool {
	return g.attempts > 0 && failures >= g.attempts
}

// A block ends, and old mistakes are forgiven, after the same time.
func (g *Guard) forgetOld() {
	for from, s := range g.sources {
		if time.Since(s.last) < g.blockFor {
			continue
		}

		s.failures = 0
		if s.users == 0 {
			delete(g.sources, from)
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
