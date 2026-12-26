package weblogin

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"time"
)

const maxLoginBody = 4096

// The half of the login that runs in the page.
//
//go:embed api.js
var script embed.FS

// Handler answers a request of somebody who is logged in.
type Handler func(http.ResponseWriter, *http.Request, Session)

// Web is the login over HTTP, with the tokens in cookies.
type Web struct {
	auth    Auth
	name    string
	guard   *Guard
	proxies []netip.Prefix
}

// NewWeb takes the name of the application, which its cookies start with.
func NewWeb(name string, auth Auth, cfg Config) (Web, error) {
	if err := cfg.Validate(); err != nil {
		return Web{}, err
	}
	proxies, err := ParseProxies(cfg.TrustedProxies)

	return Web{auth: auth, name: name, guard: NewGuard(cfg.LoginAttempts, cfg.BlockFor), proxies: proxies}, err
}

// Routes adds what every application needs: logging in and out.
func (web Web) Routes(mux *http.ServeMux) {
	handle(mux, "GET /api.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, script, "api.js")
	})
	handle(mux, "POST /api/login", web.logIn)
	handle(mux, "POST /api/refresh", web.refresh)
	handle(mux, "POST /api/logout", web.logOut)
	handle(mux, "GET /api/session", web.Require(func(w http.ResponseWriter, _ *http.Request, _ Session) {
		w.WriteHeader(http.StatusNoContent)
	}))
}

// DeviceRoutes adds the list of the devices that are logged in, and logging them out.
func (web Web) DeviceRoutes(mux *http.ServeMux) {
	handle(mux, "GET /api/sessions", web.Require(web.devices))
	handle(mux, "DELETE /api/sessions", web.Require(web.endOthers))
	handle(mux, "DELETE /api/sessions/{id}", web.Require(web.end))
}

// Require lets in who is logged in.
func (web Web) Require(next Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, err := web.auth.Authenticate(r.Context(), web.accessCookie().read(r))
		if err != nil {
			refuse(w, err)
			return
		}

		next(w, r, session)
	}
}

// Start logs the browser in without asking for the password, after the account
// is set up or its password changed.
func (web Web) Start(w http.ResponseWriter, r *http.Request, userID string) {
	tokens, err := web.auth.Start(r.Context(), userID, web.client(r))
	web.give(w, r, tokens, err)
}

// Verify runs a check of a password behind the guard. When it does not pass, it
// answers itself, with the status given for a wrong one.
func (web Web) Verify(w http.ResponseWriter, r *http.Request, wrong int, check func() (bool, error)) bool {
	return web.guarded(w, r, wrong, "wrong username or password", check)
}

// guarded is Verify with the reason to give for a wrong one.
func (web Web) guarded(w http.ResponseWriter, r *http.Request, wrong int, reason string, check func() (bool, error)) bool {
	address := ClientAddress(r, web.proxies)

	ok, blocked, err := web.guard.Try(address, check)
	switch {
	case err != nil:
		refuse(w, err)
	case blocked > 0:
		http.Error(w, fmt.Sprintf("too many failed logins, try again in %.0f minutes", math.Ceil(blocked.Minutes())), http.StatusTooManyRequests)
	case !ok:
		slog.Info("failed login", "address", address)
		http.Error(w, reason, wrong)
	}

	return ok
}

func (web Web) logIn(w http.ResponseWriter, r *http.Request) {
	given, ok := credentialsOf(w, r)
	if !ok {
		return
	}

	var userID string
	passed := web.Verify(w, r, http.StatusUnauthorized, func() (ok bool, err error) {
		userID, ok, err = web.auth.accounts.Check(r.Context(), given.Username, given.Password)
		return ok, err
	})
	if passed && web.secondStep(w, r, userID, given.Code) {
		web.Start(w, r, userID)
	}
}

// secondStep asks who has it turned on for a code. When it does not pass, it
// answers itself.
func (web Web) secondStep(w http.ResponseWriter, r *http.Request, userID, code string) bool {
	enabled, err := web.auth.TOTPEnabled(r.Context(), userID)
	switch {
	case err != nil:
		refuse(w, err)
		return false
	case !enabled:
		return true
	case code == "":
		refuse(w, ErrCodeRequired)
		return false
	}

	return web.guarded(w, r, http.StatusUnauthorized, ErrWrongCode.Error(), func() (bool, error) {
		err := web.auth.CheckCode(r.Context(), userID, code)
		if errors.Is(err, ErrWrongCode) {
			return false, nil // Counted by the guard too.
		}

		return err == nil, err
	})
}

type credentials struct{ Username, Password, Code string }

// credentialsOf reads them from the request, and answers itself when it cannot.
func credentialsOf(w http.ResponseWriter, r *http.Request) (given credentials, ok bool) {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBody)).Decode(&given); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return given, false
	}

	return given, true
}

func (web Web) refresh(w http.ResponseWriter, r *http.Request) {
	tokens, err := web.auth.Refresh(r.Context(), web.refreshCookie().read(r), web.client(r))
	// The cookies stay after a refusal, another tab may have just renewed them.
	web.give(w, r, tokens, err)
}

func (web Web) logOut(w http.ResponseWriter, r *http.Request) {
	if err := web.auth.LogOut(r.Context(), web.refreshCookie().read(r)); err != nil {
		refuse(w, err)
		return
	}

	web.accessCookie().remove(w, r)
	web.refreshCookie().remove(w, r)
	w.WriteHeader(http.StatusNoContent)
}

type device struct {
	ID        string    `json:"id"`
	Current   bool      `json:"current"`
	Address   string    `json:"address"`
	UserAgent string    `json:"userAgent"`
	Created   time.Time `json:"created"`
	Refreshed time.Time `json:"refreshed"`
}

func (web Web) devices(w http.ResponseWriter, r *http.Request, current Session) {
	sessions, err := web.auth.Sessions(r.Context(), current.UserID)
	if err != nil {
		refuse(w, err)
		return
	}

	devices := []device{}
	for _, s := range sessions {
		devices = append(devices, device{
			ID: s.ID, Current: s.ID == current.ID, Address: s.Address, UserAgent: s.UserAgent,
			Created: s.Created, Refreshed: s.Refreshed,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(devices)
}

func (web Web) end(w http.ResponseWriter, r *http.Request, current Session) {
	done(w, web.auth.End(r.Context(), current.UserID, r.PathValue("id")))
}

func (web Web) endOthers(w http.ResponseWriter, r *http.Request, current Session) {
	done(w, web.auth.EndOthers(r.Context(), current.UserID, current.ID))
}

func (web Web) client(r *http.Request) Client {
	return Client{Address: ClientAddress(r, web.proxies).String(), UserAgent: r.UserAgent()}
}

// give puts the new tokens in the cookies.
func (web Web) give(w http.ResponseWriter, r *http.Request, tokens Tokens, err error) {
	if err != nil {
		refuse(w, err)
		return
	}

	web.accessCookie().set(w, r, tokens.Access, tokens.AccessExpires)
	web.refreshCookie().set(w, r, tokens.Refresh, tokens.RefreshExpires)
	w.WriteHeader(http.StatusNoContent)
}

// Other pages cannot make the browser post to these.
func handle(mux *http.ServeMux, pattern string, handler http.HandlerFunc) {
	mux.Handle(pattern, http.NewCrossOriginProtection().Handler(handler))
}

func done(w http.ResponseWriter, err error) {
	if err != nil {
		refuse(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// refuse answers with the reason when the client can do something about it.
func refuse(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrLoginRequired), errors.Is(err, ErrCodeRequired):
		http.Error(w, err.Error(), http.StatusUnauthorized)
	case errors.Is(err, ErrCodesBlocked):
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	case errors.Is(err, ErrPasswordSet):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, ErrPasswordTooShort), errors.Is(err, ErrPasswordTooLong):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		slog.Error("login failed", "error", err)
		http.Error(w, "login failed", http.StatusInternalServerError)
	}
}
