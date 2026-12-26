// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestAuthnRequestIssuerFormat(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "Omitted", have: ""},
		{name: "Entity", have: string(saml.EntityNameIDFormat)},
		{name: "Padded", have: " " + string(saml.EntityNameIDFormat) + "\n"},
		{name: "Unspecified", have: string(saml.UnspecifiedNameIDFormat), expected: "an issuer which is not of the entity format"},
		{name: "EmailAddress", have: string(saml.EmailAddressNameIDFormat), expected: "an issuer which is not of the entity format"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			body := signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) { request.Issuer.Format = tc.have })
			form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}

			r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			req, err := NewAuthnRequest(&test.IDP, r)
			require.NoError(t, err)

			err = req.Validate()
			if tc.expected == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, saml.ErrMalformedRequest)
			assert.Contains(t, saml.ToStatusError(err).Debug(), tc.expected)
		})
	}
}

func TestQueryIssuerFormatIsNotRestricted(t *testing.T) {
	f := newQueryFixture(t)
	query := f.attributeQuery()
	query.Issuer.Format = string(saml.UnspecifiedNameIDFormat)

	assert.Equal(t, saml.StatusSuccess, f.queryAttributes(t, query).Response.Status.StatusCode.Value)
}
