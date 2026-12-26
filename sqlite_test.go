package weblogin

import (
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

var now = time.Unix(1_800_000_000, 0)

func newStore(t *testing.T) Store {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "test.db")+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	store, err := NewSQLite(db)
	if err != nil {
		t.Fatal(err)
	}

	return store
}

func session(id, userID string) Session {
	return Session{
		ID: id, UserID: userID, Stamp: []byte("stamp"),
		Access: []byte("access"), Refresh: []byte("refresh"),
		Address: "192.0.2.1", UserAgent: "Firefox",
		Created: now, Refreshed: now, Expires: now.Add(time.Hour),
	}
}

func add(t *testing.T, store Store, sessions ...Session) {
	for _, s := range sessions {
		if err := store.Add(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
}

func ids(t *testing.T, store Store, userID string) (ids []string) {
	sessions, err := store.Sessions(t.Context(), userID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sessions {
		ids = append(ids, s.ID)
	}

	return ids
}

func TestSessionIsKeptWhole(t *testing.T) {
	store := newStore(t)
	add(t, store, session("a", "1"))

	got, err := store.Session(t.Context(), "a")
	if err != nil || !reflect.DeepEqual(got, session("a", "1")) {
		t.Errorf("got %+v, %v", got, err)
	}

	if _, err := store.Session(t.Context(), "b"); !errors.Is(err, ErrNoSession) {
		t.Errorf("unknown session: %v", err)
	}
}

func TestRotateWorksOnce(t *testing.T) {
	store := newStore(t)
	add(t, store, session("a", "1"))

	next := session("a", "1")
	next.Refresh = []byte("next")

	for _, want := range []bool{true, false} {
		if rotated, err := store.Rotate(t.Context(), next, []byte("refresh")); err != nil || rotated != want {
			t.Errorf("rotated = %v, %v, want %v", rotated, err, want)
		}
	}
}

func TestDeleteOnlyOwnSessions(t *testing.T) {
	store := newStore(t)
	add(t, store, session("a", "1"), session("b", "1"), session("c", "1"), session("d", "2"))

	store.Delete(t.Context(), "2", "a") // Not theirs.
	store.Delete(t.Context(), "1", "b")
	if got := ids(t, store, "1"); len(got) != 2 {
		t.Errorf("after delete: %v", got)
	}

	store.DeleteAll(t.Context(), "1", "c")
	if got := ids(t, store, "1"); len(got) != 1 || got[0] != "c" {
		t.Errorf("after delete of the others: %v", got)
	}

	store.DeleteAll(t.Context(), "1", "")
	if got := ids(t, store, "1"); len(got) != 0 {
		t.Errorf("after delete of all: %v", got)
	}
	if got := ids(t, store, "2"); len(got) != 1 {
		t.Errorf("another user: %v", got)
	}
}

func TestExpiredSessionsAreRemoved(t *testing.T) {
	store := newStore(t)
	add(t, store, session("old", "1"))

	later := session("new", "1")
	later.Created = now.Add(time.Hour)
	add(t, store, later)

	if got := ids(t, store, "1"); len(got) != 1 || got[0] != "new" {
		t.Errorf("got %v", got)
	}
}

func TestTableOfAnOlderVersionGetsTheNewColumn(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	_, err = db.Exec(`CREATE TABLE weblogin_sessions (
		id TEXT PRIMARY KEY, user_id TEXT NOT NULL, stamp BLOB NOT NULL, access BLOB NOT NULL, refresh BLOB NOT NULL,
		address TEXT NOT NULL, user_agent TEXT NOT NULL, created INTEGER NOT NULL, refreshed INTEGER NOT NULL, expires INTEGER NOT NULL)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO weblogin_sessions VALUES ('old', 'kacper', 'stamp', 'access', 'refresh', '192.0.2.1', 'Firefox', 1, 1, 2)`)
	if err != nil {
		t.Fatal(err)
	}

	for range 2 { // The second time finds the column already there.
		store, err := NewSQLite(db)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := store.Session(t.Context(), "old"); err != nil || len(got.Previous) != 0 {
			t.Fatalf("got %+v, %v", got, err)
		}
	}
}

func newTOTP(t *testing.T) Store {
	store := newStore(t)
	if err := store.SetTOTP(t.Context(), "1", "secret"); err != nil {
		t.Fatal(err)
	}

	return store
}

func totpOf(t *testing.T, store Store, userID string) TOTP {
	totp, err := store.TOTP(t.Context(), userID)
	if err != nil {
		t.Fatal(err)
	}

	return totp
}

func TestCodeWorksOnce(t *testing.T) {
	store := newTOTP(t)
	if totpOf(t, store, "1").Enabled() {
		t.Error("enabled before the first code")
	}

	for _, use := range []struct {
		step int64
		want bool
	}{{10, true}, {10, false}, {9, false}, {11, true}} {
		if used, err := store.UseCode(t.Context(), "1", use.step); err != nil || used != use.want {
			t.Errorf("step %d: used = %v, %v", use.step, used, err)
		}
	}

	if !totpOf(t, store, "1").Enabled() {
		t.Error("not enabled")
	}
}

func TestAttemptsAreLimited(t *testing.T) {
	store := newTOTP(t)
	count := func(at time.Time, want int) {
		t.Helper()
		if got, err := store.CountAttempt(t.Context(), "1", 2, at, at.Add(-time.Hour)); err != nil || got != want {
			t.Errorf("attempt = %d, %v, want %d", got, err, want)
		}
	}

	count(now, 1)
	count(now, 2)
	count(now.Add(time.Minute), 0)
	count(now.Add(time.Hour), 1) // A refused try does not make the block longer.
	count(now.Add(time.Hour), 2)

	store.ForgetAttempts(t.Context(), "1")
	count(now.Add(time.Hour), 1)

	store.UseCode(t.Context(), "1", 1)
	count(now.Add(time.Hour), 1)
}

func TestNewSecretStartsAgain(t *testing.T) {
	store := newTOTP(t)
	store.UseCode(t.Context(), "1", 10)
	store.SetTOTP(t.Context(), "1", "another")

	if got := totpOf(t, store, "1"); got.Secret != "another" || got.Enabled() {
		t.Errorf("got %+v", got)
	}

	store.DeleteTOTP(t.Context(), "1")
	if _, err := store.TOTP(t.Context(), "1"); !errors.Is(err, ErrNoTOTP) {
		t.Errorf("after delete: %v", err)
	}
}
