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
	for name, tc := range map[string]struct {
		format string
		err    string
	}{
		"omitted":       {format: ""},
		"entity":        {format: string(saml.EntityNameIDFormat)},
		"padded":        {format: " " + string(saml.EntityNameIDFormat) + "\n"},
		"unspecified":   {format: string(saml.UnspecifiedNameIDFormat), err: "an issuer which is not of the entity format"},
		"email address": {format: string(saml.EmailAddressNameIDFormat), err: "an issuer which is not of the entity format"},
	} {
		t.Run(name, func(t *testing.T) {
			test := signatureTestIDP(t)
			body := signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) { request.Issuer.Format = tc.format })
			form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}

			r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			req, err := NewAuthnRequest(&test.IDP, r)
			require.NoError(t, err)

			err = req.Validate()
			if tc.err == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, saml.ErrMalformedRequest)
			assert.Contains(t, saml.ToStatusError(err).Debug(), tc.err)
		})
	}
}

func TestQueryIssuerFormatIsNotRestricted(t *testing.T) {
	f := newQueryFixture(t)
	query := f.attributeQuery()
	query.Issuer.Format = string(saml.UnspecifiedNameIDFormat)

	assert.Equal(t, saml.StatusSuccess, f.queryAttributes(t, query).Response.Status.StatusCode.Value)
}
