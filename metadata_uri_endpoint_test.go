// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEndpointURIBindingLocation(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
		err      string
	}{
		{name: "ShouldKeepLocation", have: "https://idp.example.com/saml/assertion", expected: "https://idp.example.com/saml/assertion"},
		{name: "ShouldRefuseOtherScheme", have: "javascript:alert(1)", err: `invalid url scheme "javascript" for binding "urn:oasis:names:tc:SAML:2.0:bindings:URI"`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual Endpoint

			err := xml.Unmarshal([]byte(`<AssertionIDRequestService Binding="`+URIBinding+`" Location="`+tc.have+`"/>`), &actual)
			if tc.err != "" {
				require.EqualError(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual.Location)
		})
	}
}
