package weblogin

import (
	"errors"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func codeAt(t *testing.T, secret string, at time.Time) string {
	code, err := totp.GenerateCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}

	return code
}

func newSecret(t *testing.T, auth Auth) string {
	key, err := auth.NewTOTP(t.Context(), "kacper", "myapp", "kacper")
	if err != nil {
		t.Fatal(err)
	}

	return key.Secret()
}

func checkCode(t *testing.T, auth Auth, code string, want error) {
	t.Helper()
	if err := auth.CheckCode(t.Context(), "kacper", code); !errors.Is(err, want) {
		t.Errorf("got %v, want %v", err, want)
	}
}

// enabled runs the test with the second step on. The code that turned it on is used.
func enabled(t *testing.T, test func(*testing.T, Auth, string)) {
	login(t, func(t *testing.T, auth Auth, _ accounts, _ Tokens) {
		secret := newSecret(t, auth)
		if err := auth.EnableTOTP(t.Context(), "kacper", codeAt(t, secret, time.Now()), ""); err != nil {
			t.Fatal(err)
		}
		time.Sleep(codePeriod)

		test(t, auth, secret)
	})
}

func TestEnableNeedsACode(t *testing.T) {
	login(t, func(t *testing.T, auth Auth, _ accounts, here Tokens) {
		there, err := auth.Start(t.Context(), "kacper", firefox)
		if err != nil {
			t.Fatal(err)
		}
		session, err := auth.Authenticate(t.Context(), here.Access)
		if err != nil {
			t.Fatal(err)
		}
		secret := newSecret(t, auth)

		err = auth.EnableTOTP(t.Context(), "kacper", "wrong", session.ID)
		if on, _ := auth.TOTPEnabled(t.Context(), "kacper"); on || !errors.Is(err, ErrWrongCode) {
			t.Fatalf("enabled = %v, %v", on, err)
		}

		if err := auth.EnableTOTP(t.Context(), "kacper", codeAt(t, secret, time.Now()), session.ID); err != nil {
			t.Fatal(err)
		}
		if on, err := auth.TOTPEnabled(t.Context(), "kacper"); !on || err != nil {
			t.Errorf("enabled = %v, %v", on, err)
		}
		if !loggedIn(t, auth, here) || loggedIn(t, auth, there) {
			t.Error("only the other devices have to be logged out")
		}
		if _, err := auth.NewTOTP(t.Context(), "kacper", "myapp", "kacper"); !errors.Is(err, ErrTOTPEnabled) {
			t.Errorf("new secret: %v", err)
		}
	})
}

func TestCodeIsTakenOnce(t *testing.T) {
	enabled(t, func(t *testing.T, auth Auth, secret string) {
		code := codeAt(t, secret, time.Now())

		checkCode(t, auth, code, nil)
		checkCode(t, auth, code, ErrWrongCode)
	})
}

func TestClockOfThePhoneMayDiffer(t *testing.T) {
	enabled(t, func(t *testing.T, auth Auth, secret string) {
		time.Sleep(10 * codePeriod)

		checkCode(t, auth, codeAt(t, secret, time.Now().Add(-2*codePeriod)), ErrWrongCode)
		checkCode(t, auth, codeAt(t, secret, time.Now().Add(-codePeriod)), nil)
		checkCode(t, auth, codeAt(t, secret, time.Now().Add(codePeriod)), nil)
	})
}

func TestWrongCodesBlock(t *testing.T) {
	enabled(t, func(t *testing.T, auth Auth, secret string) {
		block := func() {
			for range defaultAttempts {
				checkCode(t, auth, "wrong", ErrWrongCode)
			}
			checkCode(t, auth, codeAt(t, secret, time.Now()), ErrCodesBlocked)
		}

		block()
		time.Sleep(defaultBlockFor)
		checkCode(t, auth, codeAt(t, secret, time.Now()), nil)

		time.Sleep(codePeriod)
		block()
		if err := auth.UnlockTOTP(t.Context(), "kacper"); err != nil {
			t.Fatal(err)
		}
		checkCode(t, auth, codeAt(t, secret, time.Now()), nil)
	})
}

func TestDisabledTakesNoCodes(t *testing.T) {
	enabled(t, func(t *testing.T, auth Auth, secret string) {
		if err := auth.DisableTOTP(t.Context(), "kacper"); err != nil {
			t.Fatal(err)
		}

		if on, err := auth.TOTPEnabled(t.Context(), "kacper"); on || err != nil {
			t.Errorf("enabled = %v, %v", on, err)
		}
		checkCode(t, auth, codeAt(t, secret, time.Now()), ErrNoTOTP)
	})
}
