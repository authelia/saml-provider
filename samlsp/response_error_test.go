// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestResponseErrorOfAnArtifact(t *testing.T) {
	answer := func(status int, err error) roundTripperFunc {
		return func(*http.Request) (*http.Response, error) {
			if err != nil {
				return nil, err
			}

			recorder := httptest.NewRecorder()
			recorder.WriteHeader(status)

			return recorder.Result(), nil
		}
	}

	testCases := []struct {
		name     string
		artifact func(sp *Provider) string
		answer   http.RoundTripper
		expected *saml.StatusError
	}{
		{"NotAnArtifact", func(*Provider) string { return "artifact" }, nil, saml.ErrMalformedRequest},
		{"AnotherIssuer", func(*Provider) string {
			return artifactFor(&saml.EntityDescriptor{EntityID: "https://other.example.com"}, 0, 1)
		}, nil, saml.ErrIssuerMismatch},
		{"UnknownEndpoint", func(sp *Provider) string { return artifactFor(spStore(sp).IDPMetadata, 1, 1) }, nil, saml.ErrArtifactResolution},
		{"PlainHTTP", func(sp *Provider) string { return artifactFor(spStore(sp).IDPMetadata, 4, 1) }, nil, saml.ErrArtifactResolution},
		{"NotReached", func(sp *Provider) string { return artifactFor(spStore(sp).IDPMetadata, 7, 1) }, answer(0, errCustomValidation), saml.ErrArtifactResolution},
		{"HTTPStatus", func(sp *Provider) string { return artifactFor(spStore(sp).IDPMetadata, 7, 1) }, answer(http.StatusNotFound, nil), saml.ErrArtifactResolution},
		{"EmptyAnswer", func(sp *Provider) string { return artifactFor(spStore(sp).IDPMetadata, 7, 1) }, answer(http.StatusOK, nil), saml.ErrMalformedRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, _ := artifactSP(t)
			if tc.answer != nil {
				spConfig(sp).HTTPClient = &http.Client{Transport: tc.answer}
			}

			_, err := resolveArtifact(t, sp, tc.artifact(sp))
			requireOnlyResponseError(t, err, tc.expected)

			switch tc.name {
			case "NotReached":
				assert.ErrorIs(t, err, errCustomValidation)
			case "PlainHTTP":
				assert.ErrorIs(t, err, saml.ErrInsecureEndpoint)
			}
		})
	}
}

func TestLogoutResponseErrorsCanBeToldApart(t *testing.T) {
	testCases := []struct {
		name     string
		query    func(t *testing.T, f *logoutResponseFixture) string
		expected []*saml.StatusError
	}{
		{"NotBase64", func(*testing.T, *logoutResponseFixture) string { return "SAMLResponse=%25" }, []*saml.StatusError{saml.ErrMalformedRequest}},
		{"NotDeflated", func(*testing.T, *logoutResponseFixture) string { return "SAMLResponse=YWJj" }, []*saml.StatusError{saml.ErrMalformedRequest}},
		{"RepeatedParameter", func(*testing.T, *logoutResponseFixture) string { return "SAMLResponse=YWJj&SAMLResponse=YWJj" }, []*saml.StatusError{saml.ErrMalformedRequest}},
		{"NotXML", func(t *testing.T, _ *logoutResponseFixture) string {
			t.Helper()

			return "SAMLResponse=" + url.QueryEscape(base64.StdEncoding.EncodeToString(deflate(t, []byte("<a>"))))
		}, []*saml.StatusError{saml.ErrMalformedRequest}},
		{"Destination", func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()
			f.setMessageInResponseTo(t, "https://other.example.com/slo", ` InResponseTo="id-request"`)

			return f.signed(t, "")
		}, []*saml.StatusError{saml.ErrDestinationMismatch}},
		{"AnotherRequest", func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()
			f.setMessageInResponseTo(t, spConfig(&f.sp).SloURL.String(), ` InResponseTo="id-other"`)

			return f.signed(t, "")
		}, []*saml.StatusError{saml.ErrInResponseToMismatch}},
		{"NoIssuer", func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()
			f.setMessageWithoutIssuer(t)

			return f.signed(t, "")
		}, []*saml.StatusError{saml.ErrIssuerMismatch}},
		{"Expired", func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()

			query := f.signed(t, "")
			now := testNow()
			setTestNow(t, now.Add(24*time.Hour))

			return query
		}, []*saml.StatusError{saml.ErrResponseExpired}},
		{"Signature", func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()

			f.key = newRSAKey(t)

			return f.signed(t, "")
		}, []*saml.StatusError{saml.ErrInvalidSignature}},
		{"ExpiredCertificate", func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()

			spConfig(&f.sp).IgnoreSigningCertificateValidityPeriod = false
			now := testNow()
			useIdentityProviderKeys(&f.sp, certificateOfKey(t, f.key, now.Add(-2*time.Hour), now.Add(-time.Hour)))

			return f.signed(t, "")
		}, []*saml.StatusError{saml.ErrInvalidSignature, saml.ErrCertificateNotCurrent}},
		{"AnotherKeyThanThatOfAnExpiredCertificate", func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()

			spConfig(&f.sp).IgnoreSigningCertificateValidityPeriod = false
			now := testNow()
			useIdentityProviderKeys(&f.sp, certificateOfKey(t, f.key, now.Add(-2*time.Hour), now.Add(-time.Hour)))
			f.key = newRSAKey(t)

			return f.signed(t, "")
		}, []*saml.StatusError{saml.ErrInvalidSignature}},
		{"NoMetadata", func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()

			query := f.signed(t, "")
			spStore(&f.sp).IDPMetadata = nil

			return query
		}, []*saml.StatusError{saml.ErrServerError}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)
			query := tc.query(t, f)

			r := httptest.NewRequest(http.MethodGet, spConfig(&f.sp).SloURL.String()+"?"+query, nil)
			requireOnlyResponseError(t, f.sp.ValidateLogoutResponseRequest(r, []string{"id-request"}), tc.expected...)
		})
	}
}

func TestPostedLogoutResponseErrorsCanBeToldApart(t *testing.T) {
	f := newLogoutResponseFixture(t)

	testCases := []struct {
		name     string
		message  string
		expected *saml.StatusError
	}{
		{"NotBase64", "%", saml.ErrMalformedRequest},
		{"NotXML", base64.StdEncoding.EncodeToString([]byte("<a>")), saml.ErrMalformedRequest},
		{"NoElement", base64.StdEncoding.EncodeToString([]byte("<!-- -->")), saml.ErrMalformedRequest},
		{"NotSigned", base64.StdEncoding.EncodeToString([]byte("<a/>")), saml.ErrSignatureRequired},
		{"AnotherRequest", signedLogoutResponseForm(t, f, "id-other"), saml.ErrInResponseToMismatch},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := postForm(spConfig(&f.sp).SloURL.String(), url.Values{"SAMLResponse": {tc.message}})
			requireOnlyResponseError(t, f.sp.ValidateLogoutResponseRequest(r, []string{"id-request"}), tc.expected)
		})
	}

	t.Run("UnreadableForm", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, spConfig(&f.sp).SloURL.String(), strings.NewReader("SAMLResponse=%zz"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		requireOnlyResponseError(t, f.sp.ValidateLogoutResponseRequest(r, []string{"id-request"}), saml.ErrMalformedRequest)
	})
}

func requireOnlyResponseError(t *testing.T, err error, expected ...*saml.StatusError) {
	t.Helper()

	var invalid *InvalidResponseError

	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, "Authentication failed", err.Error())

	var statusErr *saml.StatusError

	require.ErrorAs(t, err, &statusErr, "%v", invalid.PrivateErr)
	assert.Equal(t, expected[0].ErrorField, statusErr.ErrorField, "%v", invalid.PrivateErr)
	assert.NotEmpty(t, statusErr.Debug())

	for name, e := range packageStatusErrors {
		matches := false

		for _, want := range expected {
			matches = matches || want == e
		}

		assert.Equal(t, matches, errors.Is(err, e), "%s: %v", name, invalid.PrivateErr)
	}
}
