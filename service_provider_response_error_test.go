// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/timeutil"
)

func TestResponseErrorsCanBeToldApart(t *testing.T) {
	past, future := testInstant(-24*time.Hour), testInstant(24*time.Hour)

	for name, tc := range map[string]struct {
		change   func(sp *ServiceProvider, response *etree.Element)
		expected *StatusError
	}{
		"destination":                   {setResponse(".", "Destination", "https://other.example.com/acs"), ErrDestinationMismatch},
		"response to another request":   {setResponse(".", "InResponseTo", "id-other"), ErrInResponseToMismatch},
		"response expired":              {setResponse(".", "IssueInstant", past), ErrResponseExpired},
		"response from the future":      {setResponse(".", "IssueInstant", future), ErrResponseNotYetValid},
		"response issuer":               {setResponseText("./Issuer", "https://other.example.com"), ErrIssuerMismatch},
		"status":                        {setResponse("./Status/StatusCode", "Value", StatusResponder), ErrReceivedStatus},
		"unreadable time":               {setResponse(".", "IssueInstant", "yesterday"), ErrMalformedRequest},
		"no assertion":                  {removeFromResponse("./Assertion"), ErrInvalidResponse},
		"assertion expired":             {setResponse("./Assertion", "IssueInstant", past), ErrResponseExpired},
		"assertion from the future":     {setResponse("./Assertion", "IssueInstant", future), ErrResponseNotYetValid},
		"assertion issuer":              {setResponseText("./Assertion/Issuer", "https://other.example.com"), ErrIssuerMismatch},
		"assertion without an ID":       {setResponse("./Assertion", "ID", ""), ErrInvalidResponse},
		"no subject":                    {removeFromResponse("./Assertion/Subject"), ErrInvalidResponse},
		"two subjects":                  {addCopyToResponse("./Assertion/Subject"), ErrInvalidResponse},
		"no bearer confirmation":        {removeFromResponse("./Assertion/Subject/SubjectConfirmation"), ErrInvalidResponse},
		"no confirmation data":          {removeFromResponse("./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData"), ErrInvalidResponse},
		"recipient":                     {setResponse("./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData", "Recipient", "https://other.example.com/acs"), ErrDestinationMismatch},
		"confirmation expired":          {setResponse("./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData", "NotOnOrAfter", past), ErrResponseExpired},
		"confirmation of other request": {setResponse("./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData", "InResponseTo", "id-other"), ErrInResponseToMismatch},
		"conditions not reached":        {setResponse("./Assertion/Conditions", "NotBefore", future), ErrResponseNotYetValid},
		"conditions expired":            {setResponse("./Assertion/Conditions", "NotOnOrAfter", past), ErrResponseExpired},
		"audience":                      {setResponseText("./Assertion/Conditions/AudienceRestriction/Audience", "https://other.example.com"), ErrAudienceMismatch},
		"no audience restriction":       {removeFromResponse("./Assertion/Conditions/AudienceRestriction"), ErrAudienceMismatch},
		"ValidateAudienceRestriction": {func(sp *ServiceProvider, _ *etree.Element) {
			spConfig(sp).ValidateAudienceRestriction = func(*Assertion) error { return errCustomValidation }
		}, ErrAudienceMismatch},
		"ValidateRequestID": {func(sp *ServiceProvider, _ *etree.Element) {
			spConfig(sp).ValidateRequestID = func(Response, []string) error { return errCustomValidation }
		}, ErrInResponseToMismatch},
		"metadata": {func(sp *ServiceProvider, _ *etree.Element) { spStore(sp).IDPMetadata = nil }, ErrServerError},
		"signature policy": {func(sp *ServiceProvider, _ *etree.Element) {
			spConfig(sp).SignatureMethods = []string{"unknown"}
		}, ErrServerError},
	} {
		t.Run(name, func(t *testing.T) {
			test, response := responseOfUnsignedAssertion(t)
			tc.change(&test.SP, response)

			_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			requireOnlyResponseError(t, err, tc.expected)

			if strings.HasPrefix(name, "Validate") {
				assert.ErrorIs(t, err, errCustomValidation)
			}
		})
	}
}

func TestResponseErrorOfSeveralConfirmationsMatchesEach(t *testing.T) {
	const confirmation = "./Assertion/Subject/SubjectConfirmation"

	test, response := responseOfUnsignedAssertion(t)
	addCopyToResponse(confirmation)(&test.SP, response)
	setResponse(confirmation+"[1]/SubjectConfirmationData", "Recipient", "https://other.example.com/acs")(&test.SP, response)
	setResponse(confirmation+"[2]/SubjectConfirmationData", "NotOnOrAfter", testInstant(-24*time.Hour))(&test.SP, response)

	_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.ErrorIs(t, err, ErrDestinationMismatch)
	require.ErrorIs(t, err, ErrResponseExpired)
	assert.Contains(t, privateError(err).Error(), "; ")
}

func TestResponseErrorOfASignature(t *testing.T) {
	parse := func(t *testing.T, sp *ServiceProvider, response *etree.Element) error {
		t.Helper()

		_, err := sp.ParseXMLResponse(context.Background(), receivedXML(t, response), []string{"id-request"}, spConfig(sp).AcsURL)

		return err
	}

	t.Run("missing", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		requireOnlyResponseError(t, parse(t, &test.SP, response), ErrSignatureRequired)
	})

	t.Run("changed", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		signed := signedByIDP(t, &test.IDP, response)
		signed.CreateAttr("Consent", "urn:example:consent")

		requireOnlyResponseError(t, parse(t, &test.SP, signed), ErrInvalidSignature)
	})

	t.Run("two", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		signed := signedByIDP(t, &test.IDP, response)
		signed.AddChild(signed.SelectElement("Signature").Copy())

		requireOnlyResponseError(t, parse(t, &test.SP, signed), ErrInvalidSignature)
	})

	t.Run("SignatureVerifier", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		spConfig(&test.SP).SignatureVerifier = recordingVerifier{}
		signed := signedByIDP(t, &test.IDP, response)
		signed.CreateAttr("Consent", "urn:example:consent")

		requireOnlyResponseError(t, parse(t, &test.SP, signed), ErrInvalidSignature)
	})

	t.Run("another certificate", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		other := *cloneIDP(&test.IDP)
		idpConfig(&other).SigningKeys[0].Signer, idpConfig(&other).SigningKeys[0].Certificate = negotiationKey()

		err := parse(t, &test.SP, signedByIDP(t, &other, response))
		requireOnlyResponseError(t, err, ErrInvalidSignature, ErrUntrustedCertificate)
	})

	t.Run("another certificate than the fingerprint", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		fingerprint, algorithm := dsigFingerprintForTest(test.Certificate), dsig.SHA256DigestMethod
		spConfig(&test.SP).IDPCertificateFingerprint, spConfig(&test.SP).IDPCertificateFingerprintAlgorithm = &fingerprint, &algorithm

		other := *cloneIDP(&test.IDP)
		idpConfig(&other).SigningKeys[0].Signer, idpConfig(&other).SigningKeys[0].Certificate = negotiationKey()

		err := parse(t, &test.SP, signedByIDP(t, &other, response))
		requireOnlyResponseError(t, err, ErrInvalidSignature, ErrUntrustedCertificate)
	})

	t.Run("another key without a certificate", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		other := *cloneIDP(&test.IDP)
		idpConfig(&other).SigningKeys[0].Signer, idpConfig(&other).SigningKeys[0].Certificate = negotiationKey()
		signed := signedByIDP(t, &other, response)
		signature := signed.SelectElement("Signature")
		signature.RemoveChild(signature.SelectElement("KeyInfo"))

		requireOnlyResponseError(t, parse(t, &test.SP, signed), ErrInvalidSignature)
	})

	t.Run("another certificate of a trusted key", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		other := *cloneIDP(&test.IDP)
		idpConfig(&other).SigningKeys[0].Certificate = certificateOfKey(t, test.Config().SigningKeys[0].Signer, testNow().Add(-time.Hour), testNow().Add(time.Hour))
		signed := signedByIDP(t, &other, response)
		signed.CreateAttr("Consent", "urn:example:consent")

		requireOnlyResponseError(t, parse(t, &test.SP, signed), ErrInvalidSignature)
	})
}

func TestResponseErrorOfACertificateOutsideItsValidityPeriod(t *testing.T) {
	test, response := responseOfUnsignedAssertion(t)
	spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = false
	key, now := test.Config().SigningKeys[0].Signer, testNow()
	expired := certificateOfKey(t, key, now.Add(-2*time.Hour), now.Add(-time.Hour))
	current := certificateOfKey(t, newRSAKey(t), now.Add(-time.Hour), now.Add(time.Hour))
	test.Config().SigningKeys[0].Certificate = expired
	signed := signedByIDP(t, &test.IDP, response)

	parse := func(message *etree.Element) error {
		_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, message), []string{"id-request"}, spConfig(&test.SP).AcsURL)

		return err
	}

	useIdentityProviderKeys(&test.SP, expired)
	requireOnlyResponseError(t, parse(signed), ErrInvalidSignature, ErrCertificateNotCurrent)

	spConfig(&test.SP).SignatureVerifier = recordingVerifier{}

	requireOnlyResponseError(t, parse(signed), ErrInvalidSignature)
	require.ErrorContains(t, errors.Unwrap(parse(signed)), "Cert is not valid at this time")

	spConfig(&test.SP).SignatureVerifier = nil

	useIdentityProviderKeys(&test.SP, current, expired)
	requireOnlyResponseError(t, parse(signed), ErrInvalidSignature, ErrCertificateNotCurrent)

	changed := signed.Copy()
	changed.CreateAttr("Consent", "urn:example:consent")
	requireOnlyResponseError(t, parse(changed), ErrInvalidSignature)

	useIdentityProviderKeys(&test.SP, current)
	requireOnlyResponseError(t, parse(signed), ErrInvalidSignature, ErrUntrustedCertificate)
}

func TestResponseErrorOfDecryption(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	body := spEncryptedResponse(t, test, req)
	spConfig(&test.SP).Key = encryptionTestKeys()[0]

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	requireOnlyResponseError(t, err, ErrDecryptionFailed)

	spConfig(&test.SP).ContentEncryptionMethods = []string{"unknown"}
	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	requireOnlyResponseError(t, err, ErrServerError)
}

func TestResponseErrorOfAReplay(t *testing.T) {
	test, response := responseOfUnsignedAssertion(t)
	body := receivedXML(t, signedByIDP(t, &test.IDP, response))

	_, err := test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, privateError(err))

	_, err = test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)
	requireOnlyResponseError(t, err, ErrReplayed)
}

func TestResponseErrorOfAMessageThatIsNotRead(t *testing.T) {
	test, _ := responseOfUnsignedAssertion(t)

	for name, message := range map[string]string{
		"not base64": "%",
		"not XML":    base64.StdEncoding.EncodeToString([]byte("<a>")),
		"no element": base64.StdEncoding.EncodeToString([]byte("<!-- -->")),
	} {
		t.Run(name, func(t *testing.T) {
			r := postForm(spConfig(&test.SP).AcsURL.String(), url.Values{"SAMLResponse": {message}})
			require.NoError(t, r.ParseForm())

			_, err := test.SP.ParseResponse(r, []string{"id-request"})
			requireOnlyResponseError(t, err, ErrMalformedRequest)

			if name != "not base64" {
				buf, err := base64.StdEncoding.DecodeString(message)
				require.NoError(t, err)

				_, err = test.SP.ParseXMLArtifactResponse(context.Background(), buf, []string{"id-request"}, "id-artifact", spConfig(&test.SP).AcsURL)
				requireOnlyResponseError(t, err, ErrMalformedRequest)
			}
		})
	}
}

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

	for name, tc := range map[string]struct {
		artifact func(sp *ServiceProvider) string
		answer   http.RoundTripper
		expected *StatusError
	}{
		"not an artifact": {func(*ServiceProvider) string { return "artifact" }, nil, ErrMalformedRequest},
		"another issuer": {func(*ServiceProvider) string {
			return artifactFor(&EntityDescriptor{EntityID: "https://other.example.com"}, 0, 1)
		}, nil, ErrIssuerMismatch},
		"unknown endpoint": {func(sp *ServiceProvider) string { return artifactFor(spStore(sp).IDPMetadata, 1, 1) }, nil, ErrArtifactResolution},
		"plain http":       {func(sp *ServiceProvider) string { return artifactFor(spStore(sp).IDPMetadata, 4, 1) }, nil, ErrArtifactResolution},
		"not reached":      {func(sp *ServiceProvider) string { return artifactFor(spStore(sp).IDPMetadata, 7, 1) }, answer(0, errCustomValidation), ErrArtifactResolution},
		"HTTP status":      {func(sp *ServiceProvider) string { return artifactFor(spStore(sp).IDPMetadata, 7, 1) }, answer(http.StatusNotFound, nil), ErrArtifactResolution},
		"empty answer":     {func(sp *ServiceProvider) string { return artifactFor(spStore(sp).IDPMetadata, 7, 1) }, answer(http.StatusOK, nil), ErrMalformedRequest},
	} {
		t.Run(name, func(t *testing.T) {
			sp, _ := artifactSP(t)
			if tc.answer != nil {
				spConfig(sp).HTTPClient = &http.Client{Transport: tc.answer}
			}

			_, err := resolveArtifact(t, sp, tc.artifact(sp))
			requireOnlyResponseError(t, err, tc.expected)

			switch name {
			case "not reached":
				assert.ErrorIs(t, err, errCustomValidation)
			case "plain http":
				assert.ErrorIs(t, err, ErrInsecureEndpoint)
			}
		})
	}
}

func TestResponseErrorOfAnArtifactResponse(t *testing.T) {
	for name, tc := range map[string]struct {
		change   func(sp *ServiceProvider, response *etree.Element)
		expected *StatusError
	}{
		"another request": {setResponse(".", "InResponseTo", "id-other"), ErrInResponseToMismatch},
		"expired":         {setResponse(".", "IssueInstant", testInstant(-24*time.Hour)), ErrResponseExpired},
		"status":          {setResponse("./Status/StatusCode", "Value", StatusRequester), ErrReceivedStatus},
		"no response":     {removeFromResponse("./Response"), ErrInvalidResponse},
		"inner response":  {setResponse("./Response", "InResponseTo", "id-other"), ErrInResponseToMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			test, response := responseOfUnsignedAssertion(t)
			artifactResponse := artifactResponseOf(response)
			tc.change(&test.SP, artifactResponse)

			_, err := test.SP.ParseXMLArtifactResponse(context.Background(), soapMessage(t, signedByIDP(t, &test.IDP, artifactResponse)), []string{"id-request"}, "id-artifact", spConfig(&test.SP).AcsURL)
			requireOnlyResponseError(t, err, tc.expected)
		})
	}
}

func TestLogoutResponseErrorsCanBeToldApart(t *testing.T) {
	for name, tc := range map[string]struct {
		query    func(t *testing.T, f *logoutResponseFixture) string
		expected []*StatusError
	}{
		"not base64":         {func(*testing.T, *logoutResponseFixture) string { return "SAMLResponse=%25" }, []*StatusError{ErrMalformedRequest}},
		"not deflated":       {func(*testing.T, *logoutResponseFixture) string { return "SAMLResponse=YWJj" }, []*StatusError{ErrMalformedRequest}},
		"repeated parameter": {func(*testing.T, *logoutResponseFixture) string { return "SAMLResponse=YWJj&SAMLResponse=YWJj" }, []*StatusError{ErrMalformedRequest}},
		"not XML": {func(t *testing.T, _ *logoutResponseFixture) string {
			t.Helper()

			return "SAMLResponse=" + url.QueryEscape(base64.StdEncoding.EncodeToString(deflate(t, []byte("<a>"))))
		}, []*StatusError{ErrMalformedRequest}},
		"destination": {func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()
			f.setMessageInResponseTo(t, "https://other.example.com/slo", ` InResponseTo="id-request"`)

			return f.signed(t, "")
		}, []*StatusError{ErrDestinationMismatch}},
		"another request": {func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()
			f.setMessageInResponseTo(t, spConfig(&f.sp).SloURL.String(), ` InResponseTo="id-other"`)

			return f.signed(t, "")
		}, []*StatusError{ErrInResponseToMismatch}},
		"no issuer": {func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()
			f.setMessageWithoutIssuer(t)

			return f.signed(t, "")
		}, []*StatusError{ErrIssuerMismatch}},
		"expired": {func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()

			query := f.signed(t, "")
			now := testNow()
			setTestNow(t, now.Add(24*time.Hour))

			return query
		}, []*StatusError{ErrResponseExpired}},
		"signature": {func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()

			f.key = newRSAKey(t)

			return f.signed(t, "")
		}, []*StatusError{ErrInvalidSignature}},
		"expired certificate": {func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()

			spConfig(&f.sp).IgnoreSigningCertificateValidityPeriod = false
			now := testNow()
			useIdentityProviderKeys(&f.sp, certificateOfKey(t, f.key, now.Add(-2*time.Hour), now.Add(-time.Hour)))

			return f.signed(t, "")
		}, []*StatusError{ErrInvalidSignature, ErrCertificateNotCurrent}},
		"another key than that of an expired certificate": {func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()

			spConfig(&f.sp).IgnoreSigningCertificateValidityPeriod = false
			now := testNow()
			useIdentityProviderKeys(&f.sp, certificateOfKey(t, f.key, now.Add(-2*time.Hour), now.Add(-time.Hour)))
			f.key = newRSAKey(t)

			return f.signed(t, "")
		}, []*StatusError{ErrInvalidSignature}},
		"no metadata": {func(t *testing.T, f *logoutResponseFixture) string {
			t.Helper()

			query := f.signed(t, "")
			spStore(&f.sp).IDPMetadata = nil

			return query
		}, []*StatusError{ErrServerError}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)
			query := tc.query(t, f)

			r := httptest.NewRequest(http.MethodGet, spConfig(&f.sp).SloURL.String()+"?"+query, nil)
			requireOnlyResponseError(t, f.sp.ValidateLogoutResponseRequest(r, []string{"id-request"}), tc.expected...)
		})
	}
}

func TestPostedLogoutResponseErrorsCanBeToldApart(t *testing.T) {
	f := newLogoutResponseFixture(t)

	for name, tc := range map[string]struct {
		message  string
		expected *StatusError
	}{
		"not base64":      {"%", ErrMalformedRequest},
		"not XML":         {base64.StdEncoding.EncodeToString([]byte("<a>")), ErrMalformedRequest},
		"no element":      {base64.StdEncoding.EncodeToString([]byte("<!-- -->")), ErrMalformedRequest},
		"not signed":      {base64.StdEncoding.EncodeToString([]byte("<a/>")), ErrSignatureRequired},
		"another request": {signedLogoutResponseForm(t, f, "id-other"), ErrInResponseToMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			r := postForm(spConfig(&f.sp).SloURL.String(), url.Values{"SAMLResponse": {tc.message}})
			requireOnlyResponseError(t, f.sp.ValidateLogoutResponseRequest(r, []string{"id-request"}), tc.expected)
		})
	}

	t.Run("unreadable form", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, spConfig(&f.sp).SloURL.String(), strings.NewReader("SAMLResponse=%zz"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		requireOnlyResponseError(t, f.sp.ValidateLogoutResponseRequest(r, []string{"id-request"}), ErrMalformedRequest)
	})
}

func requireOnlyResponseError(t *testing.T, err error, expected ...*StatusError) {
	t.Helper()

	var invalid *InvalidResponseError

	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, "Authentication failed", err.Error())

	var statusErr *StatusError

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

func responseOfUnsignedAssertion(t *testing.T) (*IdentityProviderTest, *etree.Element) {
	t.Helper()

	test, response := unsignedResponseOfSignedAssertion(t)
	assertion := response.SelectElement("Assertion")
	assertion.RemoveChild(assertion.SelectElement("Signature"))

	return test, response
}

func testInstant(offset time.Duration) string {
	return fixtureNow.Add(offset).Format(timeutil.TimeFormat)
}

func setResponse(path, attribute, value string) func(*ServiceProvider, *etree.Element) {
	return func(_ *ServiceProvider, response *etree.Element) {
		response.FindElement(path).CreateAttr(attribute, value)
	}
}

func setResponseText(path, value string) func(*ServiceProvider, *etree.Element) {
	return func(_ *ServiceProvider, response *etree.Element) { response.FindElement(path).SetText(value) }
}

func removeFromResponse(path string) func(*ServiceProvider, *etree.Element) {
	return func(_ *ServiceProvider, response *etree.Element) {
		el := response.FindElement(path)
		el.Parent().RemoveChild(el)
	}
}

func addCopyToResponse(path string) func(*ServiceProvider, *etree.Element) {
	return func(_ *ServiceProvider, response *etree.Element) {
		el := response.FindElement(path)
		el.Parent().AddChild(el.Copy())
	}
}
