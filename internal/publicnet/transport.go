// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package publicnet

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"syscall"
)

// Transport returns the transport that the default clients share. It has the settings that [http.DefaultTransport] has when
// it is first called, if that is an [http.Transport].
var Transport = sync.OnceValue(func() http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true}
	}

	return newTransport(base)
})

// transport sends a request directly, to an address that is checked when it is connected to, or through a proxy.
type transport struct {
	direct, proxied *http.Transport
	proxy           func(*http.Request) (*url.URL, error)
	lookup          func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func newTransport(base *http.Transport) *transport {
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: dialKeepAlive, ControlContext: checkConnection}

	direct := base.Clone()
	direct.Proxy = nil
	direct.DialContext = dialer.DialContext
	direct.DialTLSContext = nil
	direct.DialTLS = nil //nolint:staticcheck // It would be used in place of DialContext.

	return &transport{direct: direct, proxied: base.Clone(), proxy: base.Proxy, lookup: net.DefaultResolver.LookupNetIP}
}

// RoundTrip implements [http.RoundTripper].
func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.proxy == nil {
		return t.direct.RoundTrip(req)
	}

	proxy, err := t.proxy(req)
	if err == nil && proxy == nil {
		return t.direct.RoundTrip(req)
	}

	if err == nil {
		err = t.checkProxied(req)
	}

	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}

		return nil, err
	}

	return t.proxied.RoundTrip(req)
}

// checkProxied returns an error unless the proxy is only told to connect to a host that is public. Without TLS it goes by
// the Host of the request, or by the Opaque of its URL, rather than by the host of the URL.
func (t *transport) checkProxied(req *http.Request) error {
	if err := t.checkHost(req.Context(), req.URL.Hostname()); err != nil || req.URL.Scheme != "http" {
		return err
	}

	if req.URL.Opaque != "" {
		return fmt.Errorf("cannot connect through a proxy to an opaque URL: %w", ErrNotPublic)
	}

	if req.Host == "" || req.Host == req.URL.Host {
		return nil
	}

	return t.checkHost(req.Context(), (&url.URL{Host: req.Host}).Hostname())
}

// checkHost returns an error unless every address of host is public. It is for a request through a proxy, which is what
// connects to the host. A name that can't be looked up here is refused, as the proxy may know it for one that isn't public.
func (t *transport) checkHost(ctx context.Context, host string) error {
	addresses := make([]netip.Addr, 1)

	var err error
	if addresses[0], err = netip.ParseAddr(host); err != nil {
		if addresses, err = t.lookup(ctx, "ip", host); err != nil {
			return fmt.Errorf("cannot find out whether the address that a proxy is to connect to is public: %w", err)
		}
	}

	if len(addresses) == 0 || slices.ContainsFunc(addresses, func(address netip.Addr) bool { return !IsPublic(address) }) {
		return fmt.Errorf("cannot connect to %s: %w", host, ErrNotPublic)
	}

	return nil
}

// checkConnection returns an error unless the address, which is the one that is about to be connected to, is public.
func checkConnection(_ context.Context, _, address string, _ syscall.RawConn) error {
	parsed, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}

	if !IsPublic(parsed.Addr()) {
		return ErrNotPublic
	}

	return nil
}

// IsPublic returns whether address is a unicast address that is reachable from everywhere.
func IsPublic(address netip.Addr) bool {
	address = address.WithZone("").Unmap()

	if nat64Prefix.Contains(address) {
		bytes := address.As16()
		address = netip.AddrFrom4([4]byte(bytes[12:]))
	}

	return address.IsGlobalUnicast() && !address.IsPrivate() &&
		!slices.ContainsFunc(specialPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(address) })
}

var (
	_ http.RoundTripper = (*transport)(nil)
)
