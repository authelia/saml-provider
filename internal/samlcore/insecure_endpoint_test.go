// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsSecureEndpointLocation(t *testing.T) {
	for _, tc := range []struct {
		location string
		secure   bool
	}{
		{"https://sp.example.com/saml2/acs", true},
		{"HTTPS://sp.example.com/saml2/acs", true},
		{"https://sp.example.com:8443/saml2/acs", true},
		{"http://sp.example.com/saml2/acs", false},
		{"HTTP://sp.example.com/saml2/acs", false},

		{"http://localhost/saml2/acs", true},
		{"http://LocalHost:8080/saml2/acs", true},
		{"http://sp.localhost:8080/saml2/acs", true},
		{"http://127.0.0.1/saml2/acs", true},
		{"http://127.10.20.30:8000/saml2/acs", true},
		{"http://[::1]:8000/saml2/acs", true},
		{"http://[::ffff:127.0.0.1]/saml2/acs", true},
		{"http://user@sp.example.com@localhost/saml2/acs", true},

		{"http://localhost.example.com/saml2/acs", false},
		{"http://127.0.0.1.example.com/saml2/acs", false},
		{"http://notlocalhost/saml2/acs", false},
		{"http://0.0.0.0/saml2/acs", false},
		{"http://[::]/saml2/acs", false},
		{"http://10.0.0.1/saml2/acs", false},

		{"", false},
		{"/saml2/acs", false},
		{"//sp.example.com/saml2/acs", false},
		{"https:///saml2/acs", false},
		{"https://:443/saml2/acs", false},
		{"https:sp.example.com/saml2/acs", false},
		{"ftp://sp.example.com/saml2/acs", false},
		{"javascript:alert(1)", false},
		{"https://sp.example.com/%zz", false},
		{"https://sp example.com/saml2/acs", false},
	} {
		t.Run(tc.location, func(t *testing.T) {
			assert.Equal(t, IsSecureEndpointLocation(tc.location), tc.secure)
		})
	}
}
