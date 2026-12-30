// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package publicnet

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsPublic(t *testing.T) {
	testCases := []struct {
		name     string
		have     []string
		expected bool
	}{
		{name: "Public", have: []string{"1.1.1.1", "8.8.8.8", "172.15.0.1", "172.32.0.1", "100.63.0.1", "2606:4700::1111", "2a00:1450:4001::1", "::ffff:8.8.8.8", "64:ff9b::808:808"}, expected: true},
		{name: "Loopback", have: []string{"127.0.0.1", "127.255.0.1", "::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1"}},
		{name: "Private", have: []string{"10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "fd00::1", "fc00::1", "::ffff:10.0.0.1", "64:ff9b::a00:1"}},
		{name: "LinkLocal", have: []string{"169.254.169.254", "fe80::1", "fe80::1%eth0", "::ffff:169.254.169.254"}},
		{name: "Special", have: []string{"0.0.0.0", "0.1.2.3", "100.64.0.1", "192.0.0.1", "192.0.2.1", "198.18.0.1", "198.19.0.1", "203.0.113.1", "240.0.0.1", "255.255.255.255", "::", "::7f00:1", "2001:db8::1", "2002:7f00:1::", "2001:0:1::1", "fec0::1", "64:ff9b:1::1", "100::1", "100:0:0:1::1"}},
		{name: "Multicast", have: []string{"224.0.0.1", "239.1.1.1", "ff02::1"}},
	}

	for _, tc := range testCases {
		for _, have := range tc.have {
			t.Run(tc.name+"/"+have, func(t *testing.T) {
				assert.Equal(t, tc.expected, IsPublic(netip.MustParseAddr(have)))
			})
		}
	}

	assert.False(t, IsPublic(netip.Addr{}))
}

func TestTransportRefusesAnAddressThatIsNotPublic(t *testing.T) {
	var requests atomic.Int32

	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) })
	plain := httptest.NewServer(handler)
	t.Cleanup(plain.Close)

	secure := httptest.NewTLSServer(handler)
	t.Cleanup(secure.Close)

	client := &http.Client{Transport: Transport()}

	for _, location := range []string{plain.URL, secure.URL, strings.Replace(plain.URL, "127.0.0.1", "localhost", 1)} {
		resp, err := client.Post(location, "text/plain", strings.NewReader("body"))
		if err == nil {
			_ = resp.Body.Close()
		}

		require.ErrorIs(t, err, ErrNotPublic)
	}

	assert.Zero(t, requests.Load())
}

func TestTransportThroughAProxy(t *testing.T) {
	var hosts []string

	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { hosts = append(hosts, r.Host) }))
	t.Cleanup(server.Close)

	address, err := url.Parse(server.URL)
	require.NoError(t, err)

	errProxy, errLookup := errors.New("the proxy is not valid"), errors.New("no such host")

	testCases := []struct {
		name         string
		have         string
		haveHost     string
		haveOpaque   string
		haveAddress  []string
		haveProxyErr error
		expected     error
	}{
		{name: "Public", have: "peer.example.com", haveAddress: []string{"8.8.8.8", "2606:4700::1111"}},
		{name: "PublicAddress", have: "8.8.8.8"},
		{name: "Private", have: "peer.example.com", haveAddress: []string{"10.0.0.1"}, expected: ErrNotPublic},
		{name: "OneOfThemPrivate", have: "peer.example.com", haveAddress: []string{"8.8.8.8", "10.0.0.1"}, expected: ErrNotPublic},
		{name: "PrivateAddress", have: "10.0.0.1", expected: ErrNotPublic},
		{name: "PrivateIPv6Address", have: "[fd00::1]", expected: ErrNotPublic},
		{name: "HostHeaderPublic", have: "8.8.8.8", haveHost: "1.1.1.1:8080"},
		{name: "HostHeaderPrivate", have: "8.8.8.8", haveHost: "10.0.0.1:8080", expected: ErrNotPublic},
		{name: "HostHeaderPrivateIPv6", have: "8.8.8.8", haveHost: "[fd00::1]:8080", expected: ErrNotPublic},
		{name: "Opaque", have: "8.8.8.8", haveOpaque: "//10.0.0.1/", expected: ErrNotPublic},
		{name: "NotFound", have: "internal", expected: errLookup},
		{name: "ProxyIsNotValid", have: "8.8.8.8", haveProxyErr: errProxy, expected: errProxy},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			hosts = nil

			transport := newTransport(&http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return address, tc.haveProxyErr }})
			transport.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
				if tc.haveAddress == nil {
					return nil, errLookup
				}

				addresses := make([]netip.Addr, 0, len(tc.haveAddress))
				for _, have := range tc.haveAddress {
					addresses = append(addresses, netip.MustParseAddr(have))
				}

				return addresses, nil
			}

			body := &closeRecorder{Reader: strings.NewReader("body")}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+tc.have+"/", body)
			require.NoError(t, err)

			req.URL.Opaque = tc.haveOpaque

			if tc.haveHost != "" {
				req.Host = tc.haveHost
			}

			resp, err := transport.RoundTrip(req)
			if err == nil {
				require.NoError(t, resp.Body.Close())
			}

			assert.True(t, body.closed.Load())

			if tc.expected != nil {
				require.ErrorIs(t, err, tc.expected)
				assert.Empty(t, hosts)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, []string{req.Host}, hosts)
		})
	}
}

type closeRecorder struct {
	io.Reader

	closed atomic.Bool
}

func (c *closeRecorder) Close() error {
	c.closed.Store(true)

	return nil
}
