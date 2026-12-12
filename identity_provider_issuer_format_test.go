package saml

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SAMLProfiles §4.1.4.1 requires the Format of the Issuer of an AuthnRequest to be omitted or be that of an entity.
func TestAuthnRequestIssuerFormat(t *testing.T) {
	for name, tc := range map[string]struct {
		format string
		err    string
	}{
		"omitted":       {format: ""},
		"entity":        {format: string(EntityNameIDFormat)},
		"padded":        {format: " " + string(EntityNameIDFormat) + "\n"},
		"unspecified":   {format: string(UnspecifiedNameIDFormat), err: "an issuer which is not of the entity format"},
		"email address": {format: string(EmailAddressNameIDFormat), err: "an issuer which is not of the entity format"},
	} {
		t.Run(name, func(t *testing.T) {
			test := signatureTestIDP(t)
			body := signedPostBody(t, &test.SP, func(request *AuthnRequest) { request.Issuer.Format = tc.format })
			form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}

			r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			req, err := NewIdpAuthnRequest(&test.IDP, r)
			require.NoError(t, err)

			err = req.Validate()
			if tc.err == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrMalformedRequest)
			assert.Contains(t, ToStatusError(err).Debug(), tc.err)
		})
	}
}

// SAMLProfiles §6.4.1 only requires a query to have an Issuer, and says nothing of its Format.
func TestQueryIssuerFormatIsNotRestricted(t *testing.T) {
	f := newQueryFixture(t)
	query := f.attributeQuery()
	query.Issuer.Format = string(UnspecifiedNameIDFormat)

	assert.Equal(t, StatusSuccess, f.queryAttributes(t, query).Response.Status.StatusCode.Value)
}
