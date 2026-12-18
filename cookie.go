package weblogin

import (
	"net/http"
	"time"
)

type cookie struct {
	name string
	path string // Where the browser sends it.
}

func (web Web) accessCookie() cookie {
	return cookie{name: web.name + "_access", path: "/"}
}

func (web Web) refreshCookie() cookie {
	return cookie{name: web.name + "_refresh", path: "/api"}
}

// read is empty when the browser has not sent the cookie.
func (c cookie) read(r *http.Request) string {
	sent, err := r.Cookie(c.nameFor(r))
	if err != nil {
		return ""
	}

	return sent.Value
}

func (c cookie) set(w http.ResponseWriter, r *http.Request, value string, expires time.Time) {
	c.write(w, r, value, int(time.Until(expires).Seconds()))
}

func (c cookie) remove(w http.ResponseWriter, r *http.Request) {
	c.write(w, r, "", -1)
}

// An application may also work over plain HTTP, so cookies are marked secure only
// when the browser came over HTTPS.
func (c cookie) write(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     c.nameFor(r),
		Value:    value,
		Path:     c.path,
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   overHTTPS(r),
	})
}

// Over HTTPS a __Host- cookie can only be set by this very host, so another
// subdomain cannot plant one. Browsers allow the prefix only with the path "/".
func (c cookie) nameFor(r *http.Request) string {
	if c.path == "/" && overHTTPS(r) {
		return "__Host-" + c.name
	}

	return c.name
}

func overHTTPS(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}
