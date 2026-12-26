package weblogin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const goodLogin = `{"username":"kacper","password":"secret"}`

func newServer(t *testing.T) *httptest.Server {
	return serve(t, New(newStore(t), accounts{"kacper": "secret"}, Lifetimes{}))
}

func serve(t *testing.T, auth Auth) *httptest.Server {
	web, err := NewWeb("app", auth, Config{LoginAttempts: 2})
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	web.Routes(mux)
	web.DeviceRoutes(mux)
	web.TOTPRoutes(mux)

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return server
}

// browser keeps its own cookies.
type browser struct {
	t      *testing.T
	url    string
	client http.Client
}

func newBrowser(t *testing.T, server *httptest.Server) browser {
	jar, _ := cookiejar.New(nil) // It never fails without options.
	return browser{t: t, url: server.URL, client: http.Client{Jar: jar}}
}

func (b browser) do(method, path, body string) (status int, answer string) {
	request, _ := http.NewRequestWithContext(b.t.Context(), method, b.url+path, strings.NewReader(body))

	response, err := b.client.Do(request)
	if err != nil {
		b.t.Fatal(err)
	}
	defer response.Body.Close()
	read, _ := io.ReadAll(response.Body)

	return response.StatusCode, string(read)
}

func (b browser) expect(status int, method, path, body string) {
	b.t.Helper()

	if got, answer := b.do(method, path, body); got != status {
		b.t.Errorf("%s %s: %d %s, want %d", method, path, got, answer, status)
	}
}

func TestLogInRefreshAndLogOut(t *testing.T) {
	b := newBrowser(t, newServer(t))

	b.expect(http.StatusUnauthorized, "GET", "/api/session", "")
	b.expect(http.StatusNoContent, "POST", "/api/login", goodLogin)
	b.expect(http.StatusNoContent, "GET", "/api/session", "")
	b.expect(http.StatusNoContent, "POST", "/api/refresh", "")
	b.expect(http.StatusNoContent, "GET", "/api/session", "")
	b.expect(http.StatusNoContent, "POST", "/api/logout", "")
	b.expect(http.StatusUnauthorized, "GET", "/api/session", "")
}

func TestCookieNames(t *testing.T) {
	server := newServer(t)

	for proto, want := range map[string]string{"http": "app_access app_refresh", "https": "__Host-app_access app_refresh"} {
		request := httptest.NewRequest("POST", "/api/login", strings.NewReader(goodLogin))
		request.Header.Set("X-Forwarded-Proto", proto)
		response := httptest.NewRecorder()
		server.Config.Handler.ServeHTTP(response, request)

		var names []string
		for _, c := range response.Result().Cookies() {
			names = append(names, c.Name)
		}
		if got := strings.Join(names, " "); got != want {
			t.Errorf("over %s: %s", proto, got)
		}

		// The same request is let in with the cookies it got.
		next := httptest.NewRequest("GET", "/api/session", nil)
		next.Header.Set("X-Forwarded-Proto", proto)
		for _, c := range response.Result().Cookies() {
			next.AddCookie(c)
		}
		response = httptest.NewRecorder()
		server.Config.Handler.ServeHTTP(response, next)

		if response.Code != http.StatusNoContent {
			t.Errorf("over %s: %d", proto, response.Code)
		}
	}
}

func TestScriptIsServed(t *testing.T) {
	b := newBrowser(t, newServer(t))

	if status, answer := b.do("GET", "/api.js", ""); status != http.StatusOK || !strings.Contains(answer, "export async function request") {
		t.Errorf("got %d %s", status, answer)
	}
}

func TestWrongPasswordsBlock(t *testing.T) {
	b := newBrowser(t, newServer(t))
	wrong := `{"username":"kacper","password":"guess"}`

	b.expect(http.StatusUnauthorized, "POST", "/api/login", wrong)
	b.expect(http.StatusTooManyRequests, "POST", "/api/login", wrong)
	b.expect(http.StatusTooManyRequests, "POST", "/api/login", goodLogin)
}

func TestBrokenCheckForgivesNothing(t *testing.T) {
	b := newBrowser(t, newServer(t))
	wrong := `{"username":"kacper","password":"guess"}`

	b.expect(http.StatusUnauthorized, "POST", "/api/login", wrong)
	b.expect(http.StatusInternalServerError, "POST", "/api/login", `{"username":"broken"}`)
	b.expect(http.StatusTooManyRequests, "POST", "/api/login", wrong)
}

func TestOtherPagesCannotPost(t *testing.T) {
	server := newServer(t)

	request := httptest.NewRequest("POST", "/api/logout", nil)
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	response := httptest.NewRecorder()
	server.Config.Handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Errorf("got %d", response.Code)
	}
}

func TestLogOutAnotherDevice(t *testing.T) {
	server := newServer(t)
	laptop, phone := newBrowser(t, server), newBrowser(t, server)
	laptop.expect(http.StatusNoContent, "POST", "/api/login", goodLogin)
	phone.expect(http.StatusNoContent, "POST", "/api/login", goodLogin)

	_, answer := laptop.do("GET", "/api/sessions", "")
	var devices []device
	if err := json.Unmarshal([]byte(answer), &devices); err != nil || len(devices) != 2 {
		t.Fatalf("devices: %s, %v", answer, err)
	}
	for _, d := range devices {
		if !d.Current {
			laptop.expect(http.StatusNoContent, "DELETE", "/api/sessions/"+d.ID, "")
		}
	}

	laptop.expect(http.StatusNoContent, "GET", "/api/session", "")
	phone.expect(http.StatusUnauthorized, "GET", "/api/session", "")
}

// serveWithCode turns the second step on, and tells the secret.
func serveWithCode(t *testing.T) (*httptest.Server, string) {
	auth := New(newStore(t), accounts{"kacper": "secret"}, Lifetimes{})
	secret := newSecret(t, auth)
	// With the code of the step before, so the current one is still unused.
	if err := auth.EnableTOTP(t.Context(), "kacper", codeAt(t, secret, time.Now().Add(-codePeriod)), ""); err != nil {
		t.Fatal(err)
	}

	return serve(t, auth), secret
}

func withCode(code string) string {
	return `{"username":"kacper","password":"secret","code":"` + code + `"}`
}

func TestLogInWithACode(t *testing.T) {
	server, secret := serveWithCode(t)
	b := newBrowser(t, server)

	// Asking for the code is not a wrong try.
	for range 3 {
		if status, answer := b.do("POST", "/api/login", goodLogin); status != http.StatusUnauthorized || answer != "code required\n" {
			t.Fatalf("got %d %s", status, answer)
		}
	}
	b.expect(http.StatusUnauthorized, "GET", "/api/session", "")

	b.expect(http.StatusNoContent, "POST", "/api/login", withCode(codeAt(t, secret, time.Now())))
	b.expect(http.StatusNoContent, "GET", "/api/session", "")
}

func TestWrongCodesBlockTheAddress(t *testing.T) {
	server, secret := serveWithCode(t)
	b := newBrowser(t, server)

	if status, answer := b.do("POST", "/api/login", withCode("wrong")); status != http.StatusUnauthorized || answer != "wrong code\n" {
		t.Errorf("got %d %s", status, answer)
	}
	b.expect(http.StatusTooManyRequests, "POST", "/api/login", withCode("wrong"))
	b.expect(http.StatusTooManyRequests, "POST", "/api/login", withCode(codeAt(t, secret, time.Now())))
}

func TestTurnTheCodeOnAndOff(t *testing.T) {
	b := newBrowser(t, newServer(t))
	b.expect(http.StatusUnauthorized, "GET", "/api/totp", "")
	b.expect(http.StatusNoContent, "POST", "/api/login", goodLogin)
	b.expect(http.StatusConflict, "POST", "/api/totp/enable", `{"code":"123456"}`)

	var key struct{ Secret, QR string }
	_, answer := b.do("POST", "/api/totp", goodLogin)
	if err := json.Unmarshal([]byte(answer), &key); err != nil || !strings.HasPrefix(key.QR, "data:image/png;base64,") {
		t.Fatalf("new secret: %s, %v", answer, err)
	}
	b.expect(http.StatusBadRequest, "POST", "/api/totp/enable", `{"code":"wrong"}`)
	b.expect(http.StatusNoContent, "POST", "/api/totp/enable", `{"code":"`+codeAt(t, key.Secret, time.Now())+`"}`)

	if _, answer := b.do("GET", "/api/totp", ""); answer != "{\"enabled\":true}\n" {
		t.Errorf("after enable: %s", answer)
	}
	b.expect(http.StatusConflict, "POST", "/api/totp", goodLogin)
	b.expect(http.StatusNoContent, "DELETE", "/api/totp", `{"username":"kacper","password":"secret"}`)

	if _, answer := b.do("GET", "/api/totp", ""); answer != "{\"enabled\":false}\n" {
		t.Errorf("after disable: %s", answer)
	}
}

func TestNewSecretNeedsThePassword(t *testing.T) {
	b := newBrowser(t, newServer(t))
	b.expect(http.StatusNoContent, "POST", "/api/login", goodLogin)

	b.expect(http.StatusBadRequest, "POST", "/api/totp", `{"username":"kacper","password":"guess"}`)
}

func TestDisableNeedsTheCodeOrThePassword(t *testing.T) {
	server, secret := serveWithCode(t)
	b := newBrowser(t, server)
	b.expect(http.StatusNoContent, "POST", "/api/login", withCode(codeAt(t, secret, time.Now())))

	b.expect(http.StatusBadRequest, "DELETE", "/api/totp", `{"username":"kacper","password":"guess"}`)
	b.expect(http.StatusNoContent, "DELETE", "/api/totp", `{"code":"`+codeAt(t, secret, time.Now().Add(codePeriod))+`"}`)
}
