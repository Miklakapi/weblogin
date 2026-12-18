package weblogin

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

var (
	someone = netip.MustParseAddr("192.168.1.5")
	other   = netip.MustParseAddr("192.168.1.6")
)

func right() (bool, error) { return true, nil }
func wrong() (bool, error) { return false, nil }

func TestGuardBlocksForAWhile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := NewGuard(3, time.Hour)

		g.Try(someone, wrong)
		g.Try(someone, wrong)
		if ok, _, _ := g.Try(someone, right); !ok {
			t.Fatal("blocked below the limit")
		}

		// A good login forgives nothing, or an own account would reset the count.
		if _, blocked, _ := g.Try(someone, wrong); blocked != time.Hour {
			t.Errorf("third failure: blocked = %v", blocked)
		}

		time.Sleep(20*time.Minute - retryDelay)
		if ok, blocked, _ := g.Try(someone, right); ok || blocked != 40*time.Minute {
			t.Errorf("while blocked: %v, %v", ok, blocked)
		}
		if ok, _, _ := g.Try(other, right); !ok {
			t.Error("another address is blocked")
		}

		time.Sleep(40 * time.Minute)
		if ok, _, _ := g.Try(someone, right); !ok {
			t.Error("still blocked after the time")
		}
	})
}

func TestGuardWithoutLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := NewGuard(-1, time.Hour)

		for range 20 {
			if _, blocked, _ := g.Try(someone, wrong); blocked != 0 {
				t.Fatalf("blocked = %v", blocked)
			}
		}
	})
}

func TestGuardBlocksNetworks(t *testing.T) {
	for _, test := range []struct {
		first, second string
		together      bool
	}{
		{"2001:db8:0:1::1", "2001:db8:0:1:ffff::2", true},
		{"2001:db8:0:1::1", "2001:db8:0:2::1", false},
		{"192.168.1.5", "::ffff:192.168.1.5", true},
		{"192.168.1.5", "192.168.1.6", false},
	} {
		synctest.Test(t, func(t *testing.T) {
			g := NewGuard(1, time.Hour)
			g.Try(netip.MustParseAddr(test.first), wrong)

			if ok, _, _ := g.Try(netip.MustParseAddr(test.second), right); ok == test.together {
				t.Errorf("%+v: let in = %v", test, ok)
			}
		})
	}
}

func TestParallelTriesKeepTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := NewGuard(5, time.Hour)

		var checked atomic.Int32
		var tries sync.WaitGroup
		for range 50 {
			tries.Go(func() {
				g.Try(someone, func() (bool, error) {
					checked.Add(1)
					return wrong()
				})
			})
		}
		tries.Wait()

		if checked.Load() != 5 {
			t.Errorf("checked %d passwords", checked.Load())
		}
	})
}

func TestSlowCheckHoldsUpOnlyItsAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := NewGuard(5, time.Hour)

		go g.Try(someone, func() (bool, error) {
			time.Sleep(time.Minute)
			return right()
		})
		synctest.Wait()

		start := time.Now()
		g.Try(other, right)

		if waited := time.Since(start); waited != 0 {
			t.Errorf("waited %v behind another address", waited)
		}
		time.Sleep(time.Minute) // Lets the slow one finish.
	})
}

func TestOnlyFailuresAreRemembered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := NewGuard(5, time.Hour)

		g.Try(someone, right)
		g.Try(other, wrong)
		if len(g.sources) != 1 {
			t.Errorf("remembers %d addresses", len(g.sources))
		}

		time.Sleep(time.Hour)
		g.Try(someone, right)
		if len(g.sources) != 0 {
			t.Errorf("still remembers %d addresses", len(g.sources))
		}
	})
}

func TestOnlyTheWrongOneWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := NewGuard(5, time.Hour)

		go g.Try(someone, wrong)
		synctest.Wait()

		start := time.Now()
		g.Try(other, right)

		if waited := time.Since(start); waited != 0 {
			t.Errorf("waited %v behind a wrong password", waited)
		}
		time.Sleep(retryDelay) // Lets the wrong one finish.
	})
}
