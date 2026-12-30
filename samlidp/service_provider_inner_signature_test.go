// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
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
		t.Run("Assertion/"+name, func(t *testing.T) {
			test, response := unsignedResponseOfSignedAssertion(t)
			tc.change(t, &test.IDP, response.FindElement("./Assertion"))

			requireInnerSignatureError(t, parseSignedArtifactResponse(t, test, response), tc.err)
			requireInnerSignatureError(t, parseSignedArtifactResponse(t, test, signedByIDP(t, &test.IDP, response)), tc.err)
		})
	}

	t.Run("ResponseWithAValidSignature", func(t *testing.T) {
		test, response := unsignedResponseOfSignedAssertion(t)
		require.NoError(t, parseSignedArtifactResponse(t, test, signedByIDP(t, &test.IDP, response)))
	})

	t.Run("ResponseChangedAfterItWasSigned", func(t *testing.T) {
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

	inclusive := func(t *testing.T, idp *Provider, el, parent *etree.Element) *etree.Element {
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

	spStore(&test.SP).ReplayStore = saml.NewMemoryReplayStore(0)
	_, err = test.SP.ParseXMLArtifactResponse(context.Background(), soapMessage(t, signedByIDP(t, &test.IDP, artifactResponse)), []string{"id-request"}, "id-artifact", spConfig(&test.SP).AcsURL)
	require.NoError(t, privateError(err))
}

func TestInvalidSignatureIsRefusedBeforeTheMessageIsUsed(t *testing.T) {
	status := func(el *etree.Element) {
		el.FindElement("./Status/StatusCode").CreateAttr("Value", saml.StatusResponder)
	}

	t.Run("Response", func(t *testing.T) {
		test, response := unsignedResponseOfSignedAssertion(t)
		signed := signedByIDP(t, &test.IDP, response)
		status(signed)

		spConfig(&test.SP).ValidateRequestID = func(saml.Response, []string) error {
			assert.Fail(t, "the response was used")

			return nil
		}

		_, err := test.SP.ParseXMLResponse(context.Background(), receivedXML(t, signed), []string{"id-request"}, spConfig(&test.SP).AcsURL)
		require.ErrorContains(t, privateError(err), "cannot validate signature on Response")
	})

	t.Run("ArtifactResponse", func(t *testing.T) {
		test, response := unsignedResponseOfSignedAssertion(t)
		signed := signedByIDP(t, &test.IDP, artifactResponseOf(response))
		status(signed)

		_, err := test.SP.ParseXMLArtifactResponse(context.Background(), soapMessage(t, signed), []string{"id-request"}, "id-artifact", spConfig(&test.SP).AcsURL)
		require.ErrorContains(t, privateError(err), "cannot validate signature on ArtifactResponse")
	})
}

type innerSignatureCase struct {
	change func(t *testing.T, idp *Provider, assertionEl *etree.Element)
	err    string
}

func innerSignatureCases(t *testing.T) map[string]innerSignatureCase {
	t.Helper()

	const invalid = "cannot validate signature on Assertion"

	resign := func(t *testing.T, idp *Provider, el *etree.Element) {
		t.Helper()

		el.RemoveChild(el.SelectElement("Signature"))
		el.AddChild(signedByIDP(t, idp, el).SelectElement("Signature"))
	}

	return map[string]innerSignatureCase{
		"WithAValidSignature": {change: func(*testing.T, *Provider, *etree.Element) {}},
		"WithoutASignature": {change: func(_ *testing.T, _ *Provider, el *etree.Element) {
			el.RemoveChild(el.SelectElement("Signature"))
		}},
		"ChangedAfterItWasSigned": {change: func(_ *testing.T, _ *Provider, el *etree.Element) {
			el.FindElement("./Subject/NameID").SetText("mallory")
		}, err: invalid},
		"SignedByAnotherKey": {change: func(t *testing.T, idp *Provider, el *etree.Element) {
			t.Helper()

			other := *cloneIDP(idp)
			idpConfig(&other).SigningKeys[0].Signer, idpConfig(&other).SigningKeys[0].Certificate = negotiationKey()
			resign(t, &other, el)
		}, err: invalid},
		"SignedWithAnAlgorithmThatIsNotAccepted": {change: func(t *testing.T, idp *Provider, el *etree.Element) {
			t.Helper()

			other := *cloneIDP(idp)
			idpConfig(&other).SigningKeys[0].SignatureMethods = []string{dsig.RSASHA1SignatureMethod}
			resign(t, &other, el)
		}, err: invalid},
		"WithTheSignatureOfAnotherElement": {change: func(_ *testing.T, _ *Provider, el *etree.Element) {
			el.CreateAttr("ID", "id-other")
		}, err: invalid},
		"WithTwoSignatures": {change: func(_ *testing.T, _ *Provider, el *etree.Element) {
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

func signedByIDP(t *testing.T, idp *Provider, el *etree.Element) *etree.Element {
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

	issuer := el.CreateElement("saml:Issuer")
	issuer.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	issuer.SetText(response.FindElement("./Issuer").Text())

	el.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", saml.StatusSuccess)
	el.AddChild(response.Copy())

	return el
}

func parseSignedArtifactResponse(t *testing.T, test *IdentityProviderTest, response *etree.Element) error {
	t.Helper()

	spStore(&test.SP).ReplayStore = saml.NewMemoryReplayStore(0)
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
