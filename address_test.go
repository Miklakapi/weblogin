package weblogin

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientAddress(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}

	for _, test := range []struct{ remote, forwarded, want string }{
		{"192.168.1.5:1000", "", "192.168.1.5"},
		{"192.168.1.5:1000", "10.0.0.1", "192.168.1.5"}, // Not a proxy, so it may lie.
		{"172.17.0.2:1000", "192.168.1.5", "192.168.1.5"},
		{"172.17.0.2:1000", "10.6.6.6, 192.168.1.5", "192.168.1.5"}, // The first one is made up.
		{"172.17.0.2:1000", "", "172.17.0.2"},
		{"[::ffff:172.17.0.2]:1000", "192.168.1.5", "192.168.1.5"},
	} {
		r := httptest.NewRequest("POST", "/api/login", nil)
		r.RemoteAddr = test.remote
		if test.forwarded != "" {
			r.Header.Set("X-Forwarded-For", test.forwarded)
		}

		if got := ClientAddress(r, proxies).String(); got != test.want {
			t.Errorf("%+v: got %s", test, got)
		}
	}
}

func TestParseProxies(t *testing.T) {
	proxies, err := ParseProxies([]string{"10.0.0.1", "172.16.0.0/12"})
	if err != nil || len(proxies) != 2 || proxies[0].String() != "10.0.0.1/32" {
		t.Errorf("got %v, %v", proxies, err)
	}

	if _, err := ParseProxies([]string{"proxy.local"}); err == nil {
		t.Error("a name is taken for an address")
	}
}
