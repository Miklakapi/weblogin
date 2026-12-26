package weblogin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

var ErrPasswordSet = errors.New("the password is already set")

// FirstAccount is the account whose password is set on the first visit.
type FirstAccount interface {
	// Ready is false while the account has no password.
	Ready(ctx context.Context) (bool, error)

	// SetUp saves the hash only while there is no password, and returns
	// ErrPasswordSet otherwise.
	SetUp(ctx context.Context, passwordHash []byte) (userID string, err error)
}

// SetUpRoutes adds setting the first password. Until it is set, anybody who opens
// the application can do it.
func (web Web) SetUpRoutes(mux *http.ServeMux, account FirstAccount) {
	handle(mux, "GET /api/account", web.ready(account))
	handle(mux, "POST /api/account", web.setUp(account))
}

// ready tells the page whether to ask for a new password or to log in.
func (web Web) ready(account FirstAccount) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ready, err := account.Ready(r.Context())
		if err != nil {
			refuse(w, err)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"ready": ready})
	}
}

func (web Web) setUp(account FirstAccount) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Refused before the hash, which is slow and anybody could ask for it.
		ready, err := account.Ready(r.Context())
		if err == nil && ready {
			err = ErrPasswordSet
		}
		if err != nil {
			refuse(w, err)
			return
		}

		given, ok := credentialsOf(w, r)
		if !ok {
			return
		}
		hash, err := HashPassword(given.Password)
		if err != nil {
			refuse(w, err)
			return
		}
		userID, err := account.SetUp(r.Context(), hash)
		if err != nil {
			refuse(w, err)
			return
		}

		// Still on after a reset of the password, so a new one alone lets nobody in.
		if web.secondStep(w, r, userID, "") {
			web.Start(w, r, userID)
		}
	}
}
