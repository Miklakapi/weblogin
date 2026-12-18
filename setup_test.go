package weblogin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// newAccount is the only user of accounts, before the first visit.
type newAccount struct{ accounts }

func (a newAccount) Ready(context.Context) (bool, error) {
	return a.accounts["kacper"] != "", nil
}

func (a newAccount) SetUp(_ context.Context, hash []byte) (string, error) {
	a.accounts["kacper"] = string(hash)
	return "kacper", nil
}

func TestSetUp(t *testing.T) {
	users := accounts{}
	web, err := NewWeb("app", New(newStore(t), users, Lifetimes{}), Config{})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	web.Routes(mux)
	web.SetUpRoutes(mux, newAccount{users})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	b := newBrowser(t, server)

	if _, answer := b.do("GET", "/api/account", ""); answer != "{\"ready\":false}\n" {
		t.Errorf("before: %s", answer)
	}
	b.expect(http.StatusBadRequest, "POST", "/api/account", `{"password":"short"}`)
	b.expect(http.StatusNoContent, "POST", "/api/account", `{"password":"correct horse"}`)
	b.expect(http.StatusNoContent, "GET", "/api/session", "")
	b.expect(http.StatusConflict, "POST", "/api/account", `{"password":"another one"}`)

	if !CheckPassword([]byte(users["kacper"]), "correct horse") {
		t.Error("the password was not saved")
	}
}
