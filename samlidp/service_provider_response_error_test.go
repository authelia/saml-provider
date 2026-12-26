// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlsp"
)

func TestResponseErrorsCanBeToldApart(t *testing.T) {
	past, future := testInstant(-24*time.Hour), testInstant(24*time.Hour)

	for name, tc := range map[string]struct {
		change   func(sp *samlsp.Provider, response *etree.Element)
		expected *saml.StatusError
	}{
		"destination":                   {setResponse(".", "Destination", "https://other.example.com/acs"), saml.ErrDestinationMismatch},
		"response to another request":   {setResponse(".", "InResponseTo", "id-other"), saml.ErrInResponseToMismatch},
		"response expired":              {setResponse(".", "IssueInstant", past), saml.ErrResponseExpired},
		"response from the future":      {setResponse(".", "IssueInstant", future), saml.ErrResponseNotYetValid},
		"response issuer":               {setResponseText("./Issuer", "https://other.example.com"), saml.ErrIssuerMismatch},
		"status":                        {setResponse("./Status/StatusCode", "Value", saml.StatusResponder), saml.ErrReceivedStatus},
		"unreadable time":               {setResponse(".", "IssueInstant", "yesterday"), saml.ErrMalformedRequest},
		"no assertion":                  {removeFromResponse("./Assertion"), saml.ErrInvalidResponse},
		"assertion expired":             {setResponse("./Assertion", "IssueInstant", past), saml.ErrResponseExpired},
		"assertion from the future":     {setResponse("./Assertion", "IssueInstant", future), saml.ErrResponseNotYetValid},
		"assertion issuer":              {setResponseText("./Assertion/Issuer", "https://other.example.com"), saml.ErrIssuerMismatch},
		"assertion without an ID":       {setResponse("./Assertion", "ID", ""), saml.ErrInvalidResponse},
		"no subject":                    {removeFromResponse("./Assertion/Subject"), saml.ErrInvalidResponse},
		"two subjects":                  {addCopyToResponse("./Assertion/Subject"), saml.ErrInvalidResponse},
		"no bearer confirmation":        {removeFromResponse("./Assertion/Subject/SubjectConfirmation"), saml.ErrInvalidResponse},
		"no confirmation data":          {removeFromResponse("./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData"), saml.ErrInvalidResponse},
		"recipient":                     {setResponse("./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData", "Recipient", "https://other.example.com/acs"), saml.ErrDestinationMismatch},
		"confirmation expired":          {setResponse("./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData", "NotOnOrAfter", past), saml.ErrResponseExpired},
		"confirmation of other request": {setResponse("./Assertion/Subject/SubjectConfirmation/SubjectConfirmationData", "InResponseTo", "id-other"), saml.ErrInResponseToMismatch},
		"conditions not reached":        {setResponse("./Assertion/Conditions", "NotBefore", future), saml.ErrResponseNotYetValid},
		"conditions expired":            {setResponse("./Assertion/Conditions", "NotOnOrAfter", past), saml.ErrResponseExpired},
		"audience":                      {setResponseText("./Assertion/Conditions/AudienceRestriction/Audience", "https://other.example.com"), saml.ErrAudienceMismatch},
		"no audience restriction":       {removeFromResponse("./Assertion/Conditions/AudienceRestriction"), saml.ErrAudienceMismatch},
		"ValidateAudienceRestriction": {func(sp *samlsp.Provider, _ *etree.Element) {
			spConfig(sp).ValidateAudienceRestriction = func(*saml.Assertion) error { return errCustomValidation }
		}, saml.ErrAudienceMismatch},
		"ValidateRequestID": {func(sp *samlsp.Provider, _ *etree.Element) {
			spConfig(sp).ValidateRequestID = func(saml.Response, []string) error { return errCustomValidation }
		}, saml.ErrInResponseToMismatch},
		"metadata": {func(sp *samlsp.Provider, _ *etree.Element) { spStore(sp).IDPMetadata = nil }, saml.ErrServerError},
		"signature policy": {func(sp *samlsp.Provider, _ *etree.Element) {
			spConfig(sp).SignatureMethods = []string{"unknown"}
		}, saml.ErrServerError},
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
	require.ErrorIs(t, err, saml.ErrDestinationMismatch)
	require.ErrorIs(t, err, saml.ErrResponseExpired)
	assert.Contains(t, privateError(err).Error(), "; ")
}

func TestResponseErrorOfASignature(t *testing.T) {
	parse := func(t *testing.T, sp *samlsp.Provider, response *etree.Element) error {
		t.Helper()

		_, err := sp.ParseXMLResponse(context.Background(), receivedXML(t, response), []string{"id-request"}, spConfig(sp).AcsURL)

		return err
	}

	t.Run("missing", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		requireOnlyResponseError(t, parse(t, &test.SP, response), saml.ErrSignatureRequired)
	})

	t.Run("changed", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		signed := signedByIDP(t, &test.IDP, response)
		signed.CreateAttr("Consent", "urn:example:consent")

		requireOnlyResponseError(t, parse(t, &test.SP, signed), saml.ErrInvalidSignature)
	})

	t.Run("two", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		signed := signedByIDP(t, &test.IDP, response)
		signed.AddChild(signed.SelectElement("Signature").Copy())

		requireOnlyResponseError(t, parse(t, &test.SP, signed), saml.ErrInvalidSignature)
	})

	t.Run("SignatureVerifier", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		spConfig(&test.SP).SignatureVerifier = recordingVerifier{}
		signed := signedByIDP(t, &test.IDP, response)
		signed.CreateAttr("Consent", "urn:example:consent")

		requireOnlyResponseError(t, parse(t, &test.SP, signed), saml.ErrInvalidSignature)
	})

	t.Run("another certificate", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		other := *cloneIDP(&test.IDP)
		idpConfig(&other).SigningKeys[0].Signer, idpConfig(&other).SigningKeys[0].Certificate = negotiationKey()

		err := parse(t, &test.SP, signedByIDP(t, &other, response))
		requireOnlyResponseError(t, err, saml.ErrInvalidSignature, saml.ErrUntrustedCertificate)
	})

	t.Run("another certificate than the fingerprint", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		fingerprint, algorithm := dsigFingerprintForTest(test.Certificate), dsig.SHA256DigestMethod
		spConfig(&test.SP).IDPCertificateFingerprint, spConfig(&test.SP).IDPCertificateFingerprintAlgorithm = &fingerprint, &algorithm

		other := *cloneIDP(&test.IDP)
		idpConfig(&other).SigningKeys[0].Signer, idpConfig(&other).SigningKeys[0].Certificate = negotiationKey()

		err := parse(t, &test.SP, signedByIDP(t, &other, response))
		requireOnlyResponseError(t, err, saml.ErrInvalidSignature, saml.ErrUntrustedCertificate)
	})

	t.Run("another key without a certificate", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		other := *cloneIDP(&test.IDP)
		idpConfig(&other).SigningKeys[0].Signer, idpConfig(&other).SigningKeys[0].Certificate = negotiationKey()
		signed := signedByIDP(t, &other, response)
		signature := signed.SelectElement("Signature")
		signature.RemoveChild(signature.SelectElement("KeyInfo"))

		requireOnlyResponseError(t, parse(t, &test.SP, signed), saml.ErrInvalidSignature)
	})

	t.Run("another certificate of a trusted key", func(t *testing.T) {
		test, response := responseOfUnsignedAssertion(t)
		other := *cloneIDP(&test.IDP)
		idpConfig(&other).SigningKeys[0].Certificate = certificateOfKey(t, test.Config().SigningKeys[0].Signer, testNow().Add(-time.Hour), testNow().Add(time.Hour))
		signed := signedByIDP(t, &other, response)
		signed.CreateAttr("Consent", "urn:example:consent")

		requireOnlyResponseError(t, parse(t, &test.SP, signed), saml.ErrInvalidSignature)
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
	requireOnlyResponseError(t, parse(signed), saml.ErrInvalidSignature, saml.ErrCertificateNotCurrent)

	spConfig(&test.SP).SignatureVerifier = recordingVerifier{}

	requireOnlyResponseError(t, parse(signed), saml.ErrInvalidSignature)
	require.ErrorContains(t, errors.Unwrap(parse(signed)), "Cert is not valid at this time")

	spConfig(&test.SP).SignatureVerifier = nil

	useIdentityProviderKeys(&test.SP, current, expired)
	requireOnlyResponseError(t, parse(signed), saml.ErrInvalidSignature, saml.ErrCertificateNotCurrent)

	changed := signed.Copy()
	changed.CreateAttr("Consent", "urn:example:consent")
	requireOnlyResponseError(t, parse(changed), saml.ErrInvalidSignature)

	useIdentityProviderKeys(&test.SP, current)
	requireOnlyResponseError(t, parse(signed), saml.ErrInvalidSignature, saml.ErrUntrustedCertificate)
}

func TestResponseErrorOfDecryption(t *testing.T) {
	test, req := encryptedPartsRequest(t)
	body := spEncryptedResponse(t, test, req)
	spConfig(&test.SP).Key = encryptionTestKeys()[0]

	_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	requireOnlyResponseError(t, err, saml.ErrDecryptionFailed)

	spConfig(&test.SP).ContentEncryptionMethods = []string{"unknown"}
	_, err = test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	requireOnlyResponseError(t, err, saml.ErrServerError)
}

func TestResponseErrorOfAReplay(t *testing.T) {
	test, response := responseOfUnsignedAssertion(t)
	body := receivedXML(t, signedByIDP(t, &test.IDP, response))

	_, err := test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, privateError(err))

	_, err = test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)
	requireOnlyResponseError(t, err, saml.ErrReplayed)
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
			requireOnlyResponseError(t, err, saml.ErrMalformedRequest)

			if name != "not base64" {
				buf, err := base64.StdEncoding.DecodeString(message)
				require.NoError(t, err)

				_, err = test.SP.ParseXMLArtifactResponse(context.Background(), buf, []string{"id-request"}, "id-artifact", spConfig(&test.SP).AcsURL)
				requireOnlyResponseError(t, err, saml.ErrMalformedRequest)
			}
		})
	}
}

func TestResponseErrorOfAnArtifactResponse(t *testing.T) {
	for name, tc := range map[string]struct {
		change   func(sp *samlsp.Provider, response *etree.Element)
		expected *saml.StatusError
	}{
		"another request": {setResponse(".", "InResponseTo", "id-other"), saml.ErrInResponseToMismatch},
		"expired":         {setResponse(".", "IssueInstant", testInstant(-24*time.Hour)), saml.ErrResponseExpired},
		"status":          {setResponse("./Status/StatusCode", "Value", saml.StatusRequester), saml.ErrReceivedStatus},
		"no response":     {removeFromResponse("./Response"), saml.ErrInvalidResponse},
		"inner response":  {setResponse("./Response", "InResponseTo", "id-other"), saml.ErrInResponseToMismatch},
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

func requireOnlyResponseError(t *testing.T, err error, expected ...*saml.StatusError) {
	t.Helper()

	var invalid *samlsp.InvalidResponseError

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

func setResponse(path, attribute, value string) func(*samlsp.Provider, *etree.Element) {
	return func(_ *samlsp.Provider, response *etree.Element) {
		response.FindElement(path).CreateAttr(attribute, value)
	}
}

func setResponseText(path, value string) func(*samlsp.Provider, *etree.Element) {
	return func(_ *samlsp.Provider, response *etree.Element) { response.FindElement(path).SetText(value) }
}

func removeFromResponse(path string) func(*samlsp.Provider, *etree.Element) {
	return func(_ *samlsp.Provider, response *etree.Element) {
		el := response.FindElement(path)
		el.Parent().RemoveChild(el)
	}
}

func addCopyToResponse(path string) func(*samlsp.Provider, *etree.Element) {
	return func(_ *samlsp.Provider, response *etree.Element) {
		el := response.FindElement(path)
		el.Parent().AddChild(el.Copy())
	}
}
