package weblogin

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const day = 24 * time.Hour

var firefox = Client{Address: "192.0.2.1", UserAgent: "Firefox"}

// accounts has the password hash of each user.
type accounts map[string]string

func (a accounts) Check(_ context.Context, username, password string) (string, bool, error) {
	if username == "broken" {
		return "", false, errors.New("the database is gone")
	}
	return username, a[username] == password, nil
}

func (a accounts) Stamp(_ context.Context, userID string) ([]byte, error) {
	return []byte(a[userID]), nil
}

// login runs the test with a fake clock and one user who has just logged in.
func login(t *testing.T, test func(*testing.T, Auth, accounts, Tokens)) {
	synctest.Test(t, func(t *testing.T) {
		users := accounts{"kacper": "hash"}
		auth := New(newStore(t), users, Lifetimes{})

		tokens, err := auth.Start(t.Context(), "kacper", firefox)
		if err != nil {
			t.Fatal(err)
		}

		test(t, auth, users, tokens)
	})
}

func loggedIn(t *testing.T, auth Auth, tokens Tokens) bool {
	_, err := auth.Authenticate(t.Context(), tokens.Access)
	if err != nil && !errors.Is(err, ErrLoginRequired) {
		t.Fatal(err)
	}

	return err == nil
}

func refresh(t *testing.T, auth Auth, tokens Tokens) (Tokens, bool) {
	next, err := auth.Refresh(t.Context(), tokens.Refresh, firefox)
	if err != nil && !errors.Is(err, ErrLoginRequired) {
		t.Fatal(err)
	}

	return next, err == nil
}

func TestAccessTokenExpires(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, tokens Tokens) {
		if !loggedIn(t, auth, tokens) {
			t.Fatal("not logged in")
		}

		time.Sleep(defaultAccess)
		if loggedIn(t, auth, tokens) {
			t.Error("still logged in")
		}
		if next, ok := refresh(t, auth, tokens); !ok || !loggedIn(t, auth, next) {
			t.Error("not refreshed")
		}
	})
}

func TestTokensAreNotTaken(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, tokens Tokens) {
		for _, access := range []string{"", "nonsense", "unknown.secret", tokens.Refresh, tokens.Access + "x"} {
			if loggedIn(t, auth, Tokens{Access: access}) {
				t.Errorf("logged in with %q", access)
			}
		}
	})
}

func TestRefreshEndsTheOldPair(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, old Tokens) {
		next, _ := refresh(t, auth, old)

		if loggedIn(t, auth, old) {
			t.Error("the old access token works")
		}
		if _, ok := refresh(t, auth, old); ok {
			t.Error("the old refresh token works")
		}
		// It was at once, like from a second tab, so the session goes on.
		if !loggedIn(t, auth, next) {
			t.Error("the session ended")
		}
	})
}

func TestUsedRefreshTokenEndsTheSession(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, stolen Tokens) {
		next, _ := refresh(t, auth, stolen)

		time.Sleep(grace)
		if _, ok := refresh(t, auth, stolen); ok {
			t.Error("the used token works")
		}
		if _, ok := refresh(t, auth, next); ok || loggedIn(t, auth, next) {
			t.Error("the session goes on")
		}
	})
}

func TestOlderRefreshTokenOnlyRefused(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, first Tokens) {
		second, _ := refresh(t, auth, first)
		time.Sleep(grace)
		third, _ := refresh(t, auth, second)

		if _, ok := refresh(t, auth, first); ok {
			t.Error("the older token works")
		}
		if !loggedIn(t, auth, third) {
			t.Error("the session ended")
		}
	})
}

func TestMadeUpRefreshTokenDoesNotEndTheSession(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, tokens Tokens) {
		next, _ := refresh(t, auth, tokens)
		time.Sleep(grace)

		id, _ := sessionID(tokens.Refresh)
		if _, ok := refresh(t, auth, Tokens{Refresh: id + ".made-up"}); ok {
			t.Error("the made up token works")
		}
		if !loggedIn(t, auth, next) {
			t.Error("the session ended")
		}
	})
}

func TestParallelRefreshWorksOnce(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, tokens Tokens) {
		var refreshed atomic.Int32
		var requests sync.WaitGroup
		for range 10 {
			requests.Go(func() {
				if _, err := auth.Refresh(t.Context(), tokens.Refresh, firefox); err == nil {
					refreshed.Add(1)
				}
			})
		}
		requests.Wait()

		if refreshed.Load() != 1 {
			t.Errorf("refreshed %d times", refreshed.Load())
		}
	})
}

func TestIdleSessionExpires(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, tokens Tokens) {
		time.Sleep(defaultIdle)

		if _, ok := refresh(t, auth, tokens); ok {
			t.Error("refreshed")
		}
	})
}

func TestSessionHasAMaximumLifetime(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, tokens Tokens) {
		start := time.Now()
		for ok := true; ok; {
			time.Sleep(29 * day)
			tokens, ok = refresh(t, auth, tokens)
		}

		if lasted := time.Since(start); lasted < defaultMax || lasted > defaultMax+29*day {
			t.Errorf("lasted %v", lasted)
		}
	})
}

func TestNewPasswordEndsTheSessions(t *testing.T) {
	for _, hash := range []string{"another", ""} {
		login(t, func(t *testing.T, auth Auth, users accounts, tokens Tokens) {
			users["kacper"] = hash

			if _, ok := refresh(t, auth, tokens); ok || loggedIn(t, auth, tokens) {
				t.Errorf("hash %q: still logged in", hash)
			}
			if sessions, err := auth.Sessions(t.Context(), "kacper"); err != nil || len(sessions) != 0 {
				t.Errorf("hash %q: listed %d, %v", hash, len(sessions), err)
			}
		})
	}
}

func TestLogOut(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, tokens Tokens) {
		for range 2 {
			if err := auth.LogOut(t.Context(), tokens.Refresh); err != nil {
				t.Fatal(err)
			}
		}

		if loggedIn(t, auth, tokens) {
			t.Error("still logged in")
		}
	})
}

func TestEndAnotherDevice(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, laptop Tokens) {
		phone, _ := auth.Start(t.Context(), "kacper", Client{UserAgent: "Safari"})
		current, _ := auth.Authenticate(t.Context(), laptop.Access)

		if err := auth.EndOthers(t.Context(), "kacper", current.ID); err != nil {
			t.Fatal(err)
		}

		if !loggedIn(t, auth, laptop) || loggedIn(t, auth, phone) {
			t.Error("the wrong device was logged out")
		}
	})
}

func TestActiveUntilTheSessionEnds(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, tokens Tokens) {
		session, _ := auth.Authenticate(t.Context(), tokens.Access)
		next, _ := refresh(t, auth, tokens)

		for _, want := range []bool{true, false} {
			if active, err := auth.Active(t.Context(), session); err != nil || active != want {
				t.Errorf("active = %v, %v, want %v", active, err, want)
			}
			auth.LogOut(t.Context(), next.Refresh)
		}
	})
}
