package weblogin

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// ClientAddress is who asks. Behind a trusted proxy it is the one the proxy names in
// X-Forwarded-For. Anybody else could write there whatever they like.
func ClientAddress(r *http.Request, proxies []netip.Prefix) netip.Addr {
	remote, _ := netip.ParseAddrPort(r.RemoteAddr)
	address := remote.Addr().Unmap()

	trusted := func(a netip.Addr) bool {
		return slices.ContainsFunc(proxies, func(p netip.Prefix) bool { return p.Contains(a) })
	}

	// Every proxy appends the address it was asked from, so the list is read from the end.
	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(forwarded) - 1; i >= 0 && trusted(address); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(forwarded[i]))
		if err != nil {
			break
		}
		address = next.Unmap()
	}

	return address
}

// ParseProxies reads the trusted proxies, each given as an address or a network
// like 172.16.0.0/12.
func ParseProxies(entries []string) ([]netip.Prefix, error) {
	var proxies []netip.Prefix

	for _, entry := range entries {
		if address, err := netip.ParseAddr(entry); err == nil {
			proxies = append(proxies, netip.PrefixFrom(address, address.BitLen()))
			continue
		}

		network, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies needs addresses or networks (got: %q)", entry)
		}
		proxies = append(proxies, network)
	}

	return proxies, nil
}
