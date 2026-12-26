// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsSecureEndpointLocation(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected bool
	}{
		{"HTTPS", "https://sp.example.com/saml2/acs", true},
		{"HTTPSUpperCase", "HTTPS://sp.example.com/saml2/acs", true},
		{"HTTPSWithPort", "https://sp.example.com:8443/saml2/acs", true},
		{"HTTP", "http://sp.example.com/saml2/acs", false},
		{"HTTPUpperCase", "HTTP://sp.example.com/saml2/acs", false},

		{"HTTPLocalhost", "http://localhost/saml2/acs", true},
		{"HTTPLocalhostWithPort", "http://LocalHost:8080/saml2/acs", true},
		{"HTTPSubdomainOfLocalhost", "http://sp.localhost:8080/saml2/acs", true},
		{"HTTPLoopback", "http://127.0.0.1/saml2/acs", true},
		{"HTTPLoopbackWithPort", "http://127.10.20.30:8000/saml2/acs", true},
		{"HTTPIPv6Loopback", "http://[::1]:8000/saml2/acs", true},
		{"HTTPMappedLoopback", "http://[::ffff:127.0.0.1]/saml2/acs", true},
		{"HTTPLocalhostAfterUserInfo", "http://user@sp.example.com@localhost/saml2/acs", true},

		{"HTTPLocalhostAsSubdomain", "http://localhost.example.com/saml2/acs", false},
		{"HTTPLoopbackAsSubdomain", "http://127.0.0.1.example.com/saml2/acs", false},
		{"HTTPNotLocalhost", "http://notlocalhost/saml2/acs", false},
		{"HTTPUnspecifiedAddress", "http://0.0.0.0/saml2/acs", false},
		{"HTTPUnspecifiedIPv6Address", "http://[::]/saml2/acs", false},
		{"HTTPPrivateAddress", "http://10.0.0.1/saml2/acs", false},

		{"Empty", "", false},
		{"Path", "/saml2/acs", false},
		{"NoScheme", "//sp.example.com/saml2/acs", false},
		{"HTTPSWithoutHost", "https:///saml2/acs", false},
		{"HTTPSWithOnlyPort", "https://:443/saml2/acs", false},
		{"HTTPSOpaque", "https:sp.example.com/saml2/acs", false},
		{"FTP", "ftp://sp.example.com/saml2/acs", false},
		{"Javascript", "javascript:alert(1)", false},
		{"InvalidEscape", "https://sp.example.com/%zz", false},
		{"SpaceInHost", "https://sp example.com/saml2/acs", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, IsSecureEndpointLocation(tc.have), tc.expected)
		})
	}
}
