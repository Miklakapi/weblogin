package weblogin

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"net/http"

	"github.com/pquerna/otp"
)

const qrSize = 240

// TOTPRoutes adds turning the second step on and off. The login asks for the
// code of who has it on also without them.
func (web Web) TOTPRoutes(mux *http.ServeMux) {
	handle(mux, "GET /api/totp", web.Require(web.totpState))
	handle(mux, "POST /api/totp", web.Require(web.newTOTP))
	handle(mux, "POST /api/totp/enable", web.Require(web.enableTOTP))
	handle(mux, "DELETE /api/totp", web.Require(web.disableTOTP))
}

func (web Web) totpState(w http.ResponseWriter, r *http.Request, current Session) {
	enabled, err := web.auth.TOTPEnabled(r.Context(), current.UserID)
	if err != nil {
		refuse(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"enabled": enabled})
}

// newTOTP answers with the secret, to scan or to type into the authenticator. It
// wants the password, so a session alone cannot lock the user out.
func (web Web) newTOTP(w http.ResponseWriter, r *http.Request, current Session) {
	given, ok := credentialsOf(w, r)
	if !ok {
		return
	}

	if !web.verifyOwner(w, r, current, given) {
		return
	}

	// The username only tells the accounts apart in the authenticator.
	key, err := web.auth.NewTOTP(r.Context(), current.UserID, web.name, cmp.Or(given.Username, web.name))
	if err != nil {
		refuse(w, err)
		return
	}
	qr, err := qrOf(key)
	if err != nil {
		refuse(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]string{"secret": key.Secret(), "qr": qr})
}

func (web Web) enableTOTP(w http.ResponseWriter, r *http.Request, current Session) {
	given, ok := credentialsOf(w, r)
	if !ok {
		return
	}

	// Not 401 for a wrong code, as the page would refresh the tokens and send it again.
	passed := web.takesCode(w, r, http.StatusBadRequest, func() error {
		return web.auth.EnableTOTP(r.Context(), current.UserID, given.Code, current.ID)
	})
	if passed {
		w.WriteHeader(http.StatusNoContent)
	}
}

// disableTOTP wants the code, or the password when the phone is lost.
func (web Web) disableTOTP(w http.ResponseWriter, r *http.Request, current Session) {
	given, ok := credentialsOf(w, r)
	if !ok {
		return
	}

	var passed bool
	if given.Code != "" {
		passed = web.takesCode(w, r, http.StatusBadRequest, func() error {
			return web.auth.CheckCode(r.Context(), current.UserID, given.Code)
		})
	} else {
		passed = web.verifyOwner(w, r, current, given)
	}
	if passed {
		done(w, web.auth.DisableTOTP(r.Context(), current.UserID))
	}
}

// verifyOwner checks that the password is of who is logged in.
func (web Web) verifyOwner(w http.ResponseWriter, r *http.Request, current Session, given credentials) bool {
	return web.Verify(w, r, http.StatusBadRequest, func() (bool, error) {
		userID, ok, err := web.auth.accounts.Check(r.Context(), given.Username, given.Password)
		return ok && userID == current.UserID, err
	})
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

	return web.takesCode(w, r, http.StatusUnauthorized, func() error {
		return web.auth.CheckCode(r.Context(), userID, code)
	})
}

// takesCode runs what checks a code behind the guard. When it does not pass, it
// answers itself, with the status given for a wrong one.
func (web Web) takesCode(w http.ResponseWriter, r *http.Request, wrong int, take func() error) bool {
	return web.guarded(w, r, wrong, ErrWrongCode.Error(), func() (bool, error) {
		err := take()
		if errors.Is(err, ErrWrongCode) {
			return false, nil // Counted by the guard too.
		}

		return err == nil, err
	})
}

// qrOf is the image of the key, ready to be the source of an img.
func qrOf(key *otp.Key) (string, error) {
	image, err := key.Image(qrSize, qrSize)
	if err != nil {
		return "", err
	}

	var encoded bytes.Buffer
	err = png.Encode(&encoded, image)

	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(encoded.Bytes()), err
}
