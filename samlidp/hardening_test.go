// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/timeutil"
)

func TestIDPValidateRequestSizeLimit(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	valid := hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer)

	pad := func(size int) []byte {
		return append(bytes.Clone(valid), bytes.Repeat([]byte(" "), size-len(valid))...)
	}

	_, err := hardeningValidate(test, pad(samlcore.MaxAuthnRequestSize))
	assert.NoError(t, err)

	_, err = hardeningValidate(test, pad(samlcore.MaxAuthnRequestSize+1))
	assert.Contains(t, errorText(err), "exceeds")
}

func TestIDPServeSSORejectsOversizedRequestsBeforeParsing(t *testing.T) {
	oversized := append(hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer), bytes.Repeat([]byte(" "), samlcore.MaxAuthnRequestSize)...)

	t.Run("Redirect", func(t *testing.T) {
		test := hardeningIDPWithSessionCheck(t)
		r := httptest.NewRequest("GET", "https://idp.example.com/saml/sso?"+url.Values{
			"SAMLRequest": {hardeningDeflate(t, oversized)},
		}.Encode(), nil)
		w := httptest.NewRecorder()
		test.IDP.ServeSSO(w, r)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("Post", func(t *testing.T) {
		test := hardeningIDPWithSessionCheck(t)
		r := httptest.NewRequest("POST", "https://idp.example.com/saml/sso", strings.NewReader(url.Values{
			"SAMLRequest": {base64.StdEncoding.EncodeToString(oversized)},
		}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		w := httptest.NewRecorder()
		test.IDP.ServeSSO(w, r)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})
}

func TestIDPServeSSORejectsMissingIssuer(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{name: "Absent", have: ""},
		{name: "Empty", have: `<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion"></Issuer>`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := hardeningIDPWithSessionCheck(t)
			r := httptest.NewRequest("GET", "https://idp.example.com/saml/sso?"+url.Values{
				"SAMLRequest": {hardeningDeflate(t, hardeningRequest(`ID="id-1"`, testNow(), tc.have))},
			}.Encode(), nil)
			w := httptest.NewRecorder()
			test.IDP.ServeSSO(w, r)
			assert.Equal(t, http.StatusBadRequest, w.Code)
		})
	}
}

func TestIDPValidateIssueInstantBounds(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	testCases := []struct {
		name     string
		have     time.Duration
		expected string
	}{
		{name: "Now", have: 0},
		{name: "AtTheSkewLimit", have: timeutil.DefaultMaxClockSkew},
		{name: "BeyondTheSkewLimit", have: timeutil.DefaultMaxClockSkew + time.Second, expected: "in the future"},
		{name: "FarFuture", have: 24 * 365 * 20 * time.Hour, expected: "in the future"},
		{name: "AtTheAgeLimit", have: -saml.DefaultMaxIssueDelay},
		{name: "BeyondTheAgeLimitWithinTheClockSkew", have: -saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew + time.Second},
		{name: "BeyondTheAgeLimitAndTheClockSkew", have: -saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew, expected: "expired"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow().Add(tc.have), hardeningIssuer))
			if tc.expected == "" {
				assert.NoError(t, err)
				return
			}

			assert.Contains(t, errorText(err), tc.expected)
		})
	}
}

func TestIDPAssertionConditionsUseIDPClock(t *testing.T) {
	testCases := []struct {
		name string
		have time.Duration
	}{
		{name: "RequestIsOld", have: -85 * time.Second},
		{name: "RequestIsCurrent", have: 0},
		{name: "SPClockIsSlightlyAhead", have: 2 * time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow().Add(tc.have), hardeningIssuer))
			require.NoError(t, err)
			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"}))

			assert.True(t, req.Assertion.Conditions.NotBefore.Equal(testNow().Add(-timeutil.DefaultMaxClockSkew)),
				"NotBefore=%s", req.Assertion.Conditions.NotBefore)
			assert.True(t, req.Assertion.Conditions.NotOnOrAfter.Equal(testNow().Add(saml.DefaultMaxIssueDelay)),
				"NotOnOrAfter=%s", req.Assertion.Conditions.NotOnOrAfter)
		})
	}
}

func TestIDPValidateRequestID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	testCases := []struct {
		name     string
		have     string
		expected bool
	}{
		{name: "Missing", have: ``},
		{name: "Empty", have: `ID=""`},
		{name: "Space", have: `ID="a b"`},
		{name: "LineFeed", have: "ID=\"a\nb\""},
		{name: "Tab", have: "ID=\"a\tb\""},
		{name: "Markup", have: `ID="a&lt;b"`},
		{name: "Quote", have: `ID="a&quot;b"`},
		{name: "Colon", have: `ID="a:b"`},
		{name: "Underscore", have: `ID="_abc"`, expected: true},
		{name: "IDPrefix", have: `ID="id-00020406.08_0a"`, expected: true},
		{name: "LeadingDigit", have: `ID="0f8fad5b-d9cb-469f-a165-70867728950e"`, expected: true},
		{name: "UnicodeLetter", have: `ID="idé"`},
		{name: "NoBreakSpace", have: "ID=\"a\u00a0b\""},
		{name: "ZeroWidth", have: "ID=\"a\u200bb\""},
		{name: "AtTheLimit", have: `ID="` + strings.Repeat("a", samlcore.MaxAuthnRequestIDLength) + `"`, expected: true},
		{name: "OverTheLimit", have: `ID="` + strings.Repeat("a", samlcore.MaxAuthnRequestIDLength+1) + `"`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := hardeningValidate(test, hardeningRequest(tc.have, testNow(), hardeningIssuer))
			if tc.expected {
				assert.NoError(t, err)
				return
			}

			assert.Contains(t, errorText(err), "request ID")
		})
	}
}

func TestIDPValidateErrorOmitsRequestID(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	_, err := hardeningValidate(test, hardeningRequest(`ID="`+strings.Repeat("x y", 1000)+`"`, testNow(), hardeningIssuer))
	assert.Contains(t, errorText(err), "request ID")
	assert.False(t, strings.Contains(err.Error(), "x y"), err.Error())
}

func TestIDPGetSPEncryptionCert(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	certData := base64.StdEncoding.EncodeToString(test.SPCertificate.Raw)

	withCert := func(use string) saml.KeyDescriptor {
		return saml.KeyDescriptor{Use: use, KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: certData}}}}}
	}
	emptyThenCert := func(use string) saml.KeyDescriptor {
		return saml.KeyDescriptor{Use: use, KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{}, {Data: certData}}}}}
	}
	noCerts := saml.KeyDescriptor{Use: "encryption"}
	emptyCert := saml.KeyDescriptor{Use: "encryption", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{}}}}}

	testCases := []struct {
		name             string
		haveDescriptors  []saml.KeyDescriptor
		expectedFound    bool
		expectedNotExist bool
	}{
		{name: "NoDescriptors", expectedNotExist: true},
		{name: "SigningOnly", haveDescriptors: []saml.KeyDescriptor{withCert("signing")}, expectedNotExist: true},
		{name: "Encryption", haveDescriptors: []saml.KeyDescriptor{withCert("encryption")}, expectedFound: true},
		{name: "UnspecifiedUse", haveDescriptors: []saml.KeyDescriptor{withCert("")}, expectedFound: true},
		{name: "EncryptionWithoutCertificates", haveDescriptors: []saml.KeyDescriptor{noCerts}},
		{name: "EncryptionWithAnEmptyCertificate", haveDescriptors: []saml.KeyDescriptor{emptyCert}},
		{name: "UnusableEncryptionThenUsable", haveDescriptors: []saml.KeyDescriptor{noCerts, withCert("encryption")}, expectedFound: true},
		{name: "UnusableEncryptionThenUnspecified", haveDescriptors: []saml.KeyDescriptor{noCerts, withCert("")}, expectedFound: true},
		{name: "UnusableEncryptionAndSigning", haveDescriptors: []saml.KeyDescriptor{noCerts, withCert("signing")}},
		{name: "EmptyThenUsableCertificateInAnEncryptionDescriptor", haveDescriptors: []saml.KeyDescriptor{emptyThenCert("encryption")}, expectedFound: true},
		{name: "EmptyThenUsableCertificateWithUnspecifiedUse", haveDescriptors: []saml.KeyDescriptor{emptyThenCert("")}, expectedFound: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &AuthnRequest{IDP: &test.IDP, Now: testNow(), spSSODescriptor: &saml.SPSSODescriptor{KeyDescriptors: tc.haveDescriptors}}
			cert, err := req.spEncryptionKey(Issuance{})

			switch {
			case tc.expectedFound:
				assert.NoError(t, err)
				assert.NotNil(t, cert)
			case tc.expectedNotExist:
				assert.Equal(t, os.ErrNotExist, err)
			default:
				assert.True(t, err != nil && err != os.ErrNotExist, fmt.Sprintf("err=%v", err))
			}
		})
	}
}

func TestNewIdpAuthnRequestLimitsPostBody(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	samlRequest := base64.StdEncoding.EncodeToString(hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))

	post := func(body io.Reader) *http.Request {
		r := httptest.NewRequest("POST", "https://idp.example.com/saml/sso", body)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		return r
	}
	form := func(size int) string {
		prefix := "SAMLRequest=" + url.QueryEscape(samlRequest) + "&RelayState="
		return prefix + strings.Repeat("a", size-len(prefix))
	}

	t.Run("AtTheLimit", func(t *testing.T) {
		req, err := NewAuthnRequest(&test.IDP, post(strings.NewReader(form(samlcore.MaxAuthnRequestBodySize))))
		require.NoError(t, err)
		assert.Equal(t, samlRequest, base64.StdEncoding.EncodeToString(req.RequestBuffer))
	})

	t.Run("OverTheLimitStopsReading", func(t *testing.T) {
		body := &countingReader{r: strings.NewReader(form(10 * samlcore.MaxAuthnRequestBodySize))}
		_, err := NewAuthnRequest(&test.IDP, post(body))
		assert.NotNil(t, err)
		assert.True(t, body.n <= samlcore.MaxAuthnRequestBodySize+1, "read %d bytes", body.n)
	})

	t.Run("LargestRequestWithEveryBase64CharacterEscapedFits", func(t *testing.T) {
		encoded := strings.Repeat("%2B", base64.StdEncoding.EncodedLen(samlcore.MaxAuthnRequestSize))
		_, err := NewAuthnRequest(&test.IDP, post(strings.NewReader("SAMLRequest="+encoded)))
		assert.True(t, err == nil || !strings.Contains(err.Error(), "too large"), "err=%v", err)
	})

	t.Run("NoBody", func(t *testing.T) {
		r, err := http.NewRequest("POST", "https://idp.example.com/saml/sso", nil)
		require.NoError(t, err)
		_, err = NewAuthnRequest(&test.IDP, r)
		assert.Equal(t, errorDebug(err), "missing form body")
	})
}

func TestIDPMaxAuthnRequestAge(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	old := hardeningRequest(`ID="id-1"`, testNow().Add(-3*time.Minute-timeutil.DefaultMaxClockSkew), hardeningIssuer)

	_, err := hardeningValidate(test, old)
	assert.ErrorContains(t, err, "expired", "the default age limit is DefaultMaxIssueDelay")

	test.Config().MaxAuthnRequestAge = 5 * time.Minute
	req, err := hardeningValidate(test, old)
	require.NoError(t, err)
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00d", NameID: "alice"}))
	assert.True(t, req.Assertion.Conditions.NotOnOrAfter.Equal(testNow().Add(saml.DefaultMaxIssueDelay)),
		"an old request must not shorten the assertion lifetime")

	test.Config().MaxAuthnRequestAge = 3 * time.Minute
	_, err = hardeningValidate(test, old)
	assert.ErrorContains(t, err, "expired")
}

func hardeningRequest(idAttr string, issueInstant time.Time, body string) []byte {
	return []byte(`<AuthnRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ` +
		`AssertionConsumerServiceURL="https://sp.example.com/saml2/acs" ` +
		`Destination="https://idp.example.com/saml/sso" ` + idAttr + ` ` +
		`IssueInstant="` + issueInstant.UTC().Format(time.RFC3339) + `" Version="2.0">` + body + `</AuthnRequest>`)
}

func hardeningValidate(test *IdentityProviderTest, buf []byte) (*AuthnRequest, error) {
	req := &AuthnRequest{Now: testNow(), IDP: &test.IDP, RequestBuffer: buf}
	req.HTTPRequest, _ = http.NewRequest("POST", "https://idp.example.com/saml/sso", nil)

	return req, req.Validate()
}

func hardeningIDPWithSessionCheck(t *testing.T) *IdentityProviderTest {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			assert.Fail(t, "request must be rejected before the session is looked up")
			return nil
		},
	}

	return test
}

func hardeningDeflate(t *testing.T, data []byte) string {
	t.Helper()

	var compressed bytes.Buffer

	w, err := flate.NewWriter(&compressed, flate.BestCompression)
	require.NoError(t, err)
	_, err = w.Write(data)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	return base64.StdEncoding.EncodeToString(compressed.Bytes())
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n

	return n, err
}
