// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

func TestSignedResponseVerifiesTheSignatureOfItsAssertion(t *testing.T) {
	for name, tc := range innerSignatureCases(t) {
		t.Run(name, func(t *testing.T) {
			test, response := unsignedResponseOfSignedAssertion(t)
			tc.change(t, &test.IDP, response.FindElement("./Assertion"))

			assertion, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			if tc.err == "" {
				require.NoError(t, privateError(err))
				assert.Equal(t, response.FindElement("./Assertion").SelectAttrValue("ID", ""), assertion.Assertion().ID)

				return
			}

			require.ErrorContains(t, privateError(err), tc.err)
			assert.Nil(t, assertion)
		})
	}
}

func TestSignedResponseVerifiesTheSignatureOfAnEncryptedAssertion(t *testing.T) {
	for name, tc := range innerSignatureCases(t) {
		t.Run(name, func(t *testing.T) {
			test, response := unsignedResponseOfSignedAssertion(t)
			assertionEl := response.FindElement("./Assertion")
			tc.change(t, &test.IDP, assertionEl)
			response.RemoveChild(assertionEl)

			encrypted := etree.NewDocument()
			require.NoError(t, encrypted.ReadFromString(encryptedAssertionTo(t, spConfig(&test.SP).Certificate, receivedXML(t, assertionEl))))
			response.AddChild(encrypted.Root())

			_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
			if tc.err == "" {
				require.NoError(t, privateError(err))

				return
			}

			require.ErrorContains(t, privateError(err), tc.err)
		})
	}
}

func TestSignedArtifactResponseVerifiesTheSignaturesInIt(t *testing.T) {
	for name, tc := range innerSignatureCases(t) {
		t.Run("assertion "+name, func(t *testing.T) {
			test, response := unsignedResponseOfSignedAssertion(t)
			tc.change(t, &test.IDP, response.FindElement("./Assertion"))

			requireInnerSignatureError(t, parseSignedArtifactResponse(t, test, response), tc.err)
			requireInnerSignatureError(t, parseSignedArtifactResponse(t, test, signedByIDP(t, &test.IDP, response)), tc.err)
		})
	}

	t.Run("response with a valid signature", func(t *testing.T) {
		test, response := unsignedResponseOfSignedAssertion(t)
		require.NoError(t, parseSignedArtifactResponse(t, test, signedByIDP(t, &test.IDP, response)))
	})

	t.Run("response changed after it was signed", func(t *testing.T) {
		test, response := unsignedResponseOfSignedAssertion(t)
		signed := signedByIDP(t, &test.IDP, response)
		signed.CreateAttr("Consent", "urn:oasis:names:tc:SAML:2.0:consent:obtained")

		require.ErrorContains(t, parseSignedArtifactResponse(t, test, signed), "cannot validate signature on Response")
	})
}

func TestSignedResponseSkipsAnAssertionWithAnInvalidSignature(t *testing.T) {
	test, response := unsignedResponseOfSignedAssertion(t)
	valid := response.FindElement("./Assertion")
	invalid := valid.Copy()
	invalid.CreateAttr("ID", "id-invalid")
	response.InsertChildAt(valid.Index(), invalid)

	assertion, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, response)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, privateError(err))
	assert.Equal(t, valid.SelectAttrValue("ID", ""), assertion.Assertion().ID)
}

func TestInnerSignaturesAreVerifiedInTheNamespacesTheyWereReceivedWith(t *testing.T) {
	const declaration, namespace = "xmlns:unused", "urn:example:unused"

	inclusive := func(t *testing.T, idp *IdentityProvider, el, parent *etree.Element) *etree.Element {
		t.Helper()

		for _, attr := range parent.Attr {
			if attr.Space == "xmlns" {
				el.CreateAttr(attr.FullKey(), attr.Value)
			}
		}

		el.CreateAttr(declaration, namespace)

		signingContext, err := idp.defaultSigningContext(context.Background(), &signingExchange{})
		require.NoError(t, err)

		signingContext.Canonicalizer = dsig.MakeC14N10RecCanonicalizer()

		signed, err := signingContext.SignEnveloped(el)
		require.NoError(t, err)
		signed.RemoveAttr(declaration)

		return signed
	}

	test, response := unsignedResponseOfSignedAssertion(t)
	assertionEl := response.FindElement("./Assertion")
	assertionEl.RemoveChild(assertionEl.SelectElement("Signature"))
	response.RemoveChild(assertionEl)
	response.CreateAttr("xmlns:soap", "http://schemas.xmlsoap.org/soap/envelope/")
	response.AddChild(inclusive(t, &test.IDP, assertionEl, response))

	received := response.Copy()
	received.CreateAttr(declaration, namespace)

	_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signedByIDP(t, &test.IDP, received)), []string{"id-request"}, spConfig(&test.SP).AcsURL)
	require.NoError(t, privateError(err))

	artifactResponse := artifactResponseOf(response)
	inner := artifactResponse.SelectElement("Response")
	artifactResponse.RemoveChild(inner)
	artifactResponse.AddChild(inclusive(t, &test.IDP, inner, artifactResponse))
	artifactResponse.CreateAttr(declaration, namespace)

	spStore(&test.SP).ReplayStore = NewMemoryReplayStore(0)
	_, err = test.SP.ParseXMLArtifactResponse(context.Background(), soapMessage(t, signedByIDP(t, &test.IDP, artifactResponse)), []string{"id-request"}, "id-artifact", spConfig(&test.SP).AcsURL)
	require.NoError(t, privateError(err))
}

func TestInvalidSignatureIsRefusedBeforeTheMessageIsUsed(t *testing.T) {
	status := func(el *etree.Element) {
		el.FindElement("./Status/StatusCode").CreateAttr("Value", StatusResponder)
	}

	t.Run("response", func(t *testing.T) {
		test, response := unsignedResponseOfSignedAssertion(t)
		signed := signedByIDP(t, &test.IDP, response)
		status(signed)

		spConfig(&test.SP).ValidateRequestID = func(Response, []string) error {
			assert.Fail(t, "the response was used")

			return nil
		}

		_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signed), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.ErrorContains(t, privateError(err), "cannot validate signature on Response")
	})

	t.Run("artifact response", func(t *testing.T) {
		test, response := unsignedResponseOfSignedAssertion(t)
		signed := signedByIDP(t, &test.IDP, artifactResponseOf(response))
		status(signed)

		_, err := test.SP.ParseXMLArtifactResponse(context.Background(), soapMessage(t, signed), []string{"id-request"}, "id-artifact", spConfig(&test.SP).AcsURL)
		require.ErrorContains(t, privateError(err), "cannot validate signature on ArtifactResponse")
	})
}

type innerSignatureCase struct {
	change func(t *testing.T, idp *IdentityProvider, assertionEl *etree.Element)
	err    string
}

func innerSignatureCases(t *testing.T) map[string]innerSignatureCase {
	t.Helper()

	const invalid = "cannot validate signature on Assertion"

	resign := func(t *testing.T, idp *IdentityProvider, el *etree.Element) {
		t.Helper()

		el.RemoveChild(el.SelectElement("Signature"))
		el.AddChild(signedByIDP(t, idp, el).SelectElement("Signature"))
	}

	return map[string]innerSignatureCase{
		"with a valid signature": {change: func(*testing.T, *IdentityProvider, *etree.Element) {}},
		"without a signature": {change: func(_ *testing.T, _ *IdentityProvider, el *etree.Element) {
			el.RemoveChild(el.SelectElement("Signature"))
		}},
		"changed after it was signed": {change: func(_ *testing.T, _ *IdentityProvider, el *etree.Element) {
			el.FindElement("./Subject/NameID").SetText("mallory")
		}, err: invalid},
		"signed by another key": {change: func(t *testing.T, idp *IdentityProvider, el *etree.Element) {
			t.Helper()

			other := *cloneIDP(idp)
			idpConfig(&other).SigningKeys[0].Signer, idpConfig(&other).SigningKeys[0].Certificate = negotiationKey()
			resign(t, &other, el)
		}, err: invalid},
		"signed with an algorithm that is not accepted": {change: func(t *testing.T, idp *IdentityProvider, el *etree.Element) {
			t.Helper()

			other := *cloneIDP(idp)
			idpConfig(&other).SigningKeys[0].SignatureMethods = []string{dsig.RSASHA1SignatureMethod}
			resign(t, &other, el)
		}, err: invalid},
		"with the signature of another element": {change: func(_ *testing.T, _ *IdentityProvider, el *etree.Element) {
			el.CreateAttr("ID", "id-other")
		}, err: invalid},
		"with two signatures": {change: func(_ *testing.T, _ *IdentityProvider, el *etree.Element) {
			el.AddChild(el.SelectElement("Signature").Copy())
		}, err: "Signature"},
	}
}

func requireInnerSignatureError(t *testing.T, err error, expected string) {
	t.Helper()

	if expected == "" {
		require.NoError(t, err)

		return
	}

	require.ErrorContains(t, err, expected)
}

func unsignedResponseOfSignedAssertion(t *testing.T) (*IdentityProviderTest, *etree.Element) {
	t.Helper()

	test, body := signedResponseWithAttributes(t)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))

	response := doc.Root()
	response.RemoveChild(response.SelectElement("Signature"))
	require.NotNil(t, response.FindElement("./Assertion/Signature"))

	return test, response
}

func signedByIDP(t *testing.T, idp *IdentityProvider, el *etree.Element) *etree.Element {
	t.Helper()

	signingContext, err := idp.defaultSigningContext(context.Background(), &signingExchange{})
	require.NoError(t, err)

	signature, err := signingContext.ConstructSignature(el.Copy(), true)
	require.NoError(t, err)

	signed := el.Copy()
	signed.AddChild(signature)

	return signed
}

func artifactResponseOf(response *etree.Element) *etree.Element {
	el := etree.NewElement("samlp:ArtifactResponse")
	el.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	el.CreateAttr("ID", "id-artifact-response")
	el.CreateAttr("InResponseTo", "id-artifact")
	el.CreateAttr("Version", "2.0")
	el.CreateAttr("IssueInstant", testClock{}.Now().UTC().Format(time.RFC3339))
	el.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", StatusSuccess)
	el.AddChild(response.Copy())

	return el
}

func parseSignedArtifactResponse(t *testing.T, test *IdentityProviderTest, response *etree.Element) error {
	t.Helper()

	spStore(&test.SP).ReplayStore = NewMemoryReplayStore(0)
	signed := signedByIDP(t, &test.IDP, artifactResponseOf(response))
	_, err := test.SP.ParseXMLArtifactResponse(context.Background(), soapMessage(t, signed), []string{"id-request"}, "id-artifact", spConfig(&test.SP).AcsURL)

	return privateError(err)
}

func soapMessage(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	envelope := etree.NewElement("soap:Envelope")
	envelope.CreateAttr("xmlns:soap", "http://schemas.xmlsoap.org/soap/envelope/")
	envelope.CreateElement("soap:Body").AddChild(el)

	return receivedXML(t, envelope)
}

func receivedXML(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())

	data, err := doc.WriteToBytes()
	require.NoError(t, err)

	return data
}
