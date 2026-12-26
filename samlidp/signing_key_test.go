// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/samlsp"
)

func TestIDPSelectsSigningKey(t *testing.T) {
	only := func(methods ...saml.SigningMethod) func(*saml.SPSSODescriptor) {
		return func(descriptor *saml.SPSSODescriptor) {
			descriptor.Extensions = &saml.Extensions{SigningMethods: methods}
		}
	}

	testCases := []struct {
		name           string
		haveIssuance   ServiceProviderIssuance
		haveConfigure  func(keys []saml.SigningKey)
		haveMetadata   func(*saml.SPSSODescriptor)
		haveKey        string
		expectedMethod string
		expectedErr    string
	}{
		{name: "FirstKeyByDefault", haveKey: "rsa", expectedMethod: dsig.RSASHA256SignatureMethod},
		{
			name: "FirstMethodOfTheFirstKey",
			haveConfigure: func(keys []saml.SigningKey) {
				keys[0].SignatureMethods = []string{dsig.RSASHA512SignatureMethod, dsig.RSASHA256SignatureMethod}
			},
			haveKey: "rsa", expectedMethod: dsig.RSASHA512SignatureMethod,
		},
		{
			name:         "KeyByID",
			haveIssuance: ServiceProviderIssuance{SigningKeyID: "ecdsa"}, haveKey: "ecdsa", expectedMethod: dsig.ECDSASHA256SignatureMethod,
		},
		{
			name:         "KeyByIDNegotiatesItsMethod",
			haveIssuance: ServiceProviderIssuance{SigningKeyID: "ecdsa"},
			haveMetadata: only(signingMethods(dsig.RSASHA256SignatureMethod, dsig.ECDSASHA512SignatureMethod)...),
			haveKey:      "ecdsa", expectedMethod: dsig.ECDSASHA512SignatureMethod,
		},
		{
			name:         "KeyByIDIsUsedAlthoughItsMethodIsNotListed",
			haveIssuance: ServiceProviderIssuance{SigningKeyID: "ecdsa"},
			haveMetadata: only(signingMethods(dsig.RSASHA512SignatureMethod)...),
			haveKey:      "ecdsa", expectedMethod: dsig.ECDSASHA256SignatureMethod,
		},
		{
			name:         "KeyByIDAndItsMethod",
			haveIssuance: ServiceProviderIssuance{SigningKeyID: "ecdsa", SignatureMethod: dsig.ECDSASHA384SignatureMethod},
			haveKey:      "ecdsa", expectedMethod: dsig.ECDSASHA384SignatureMethod,
		},
		{
			name:         "KeyByIDAndAMethodOfAnotherKey",
			haveIssuance: ServiceProviderIssuance{SigningKeyID: "ecdsa", SignatureMethod: dsig.RSASHA256SignatureMethod},
			expectedErr:  "can't be used with the signature method",
		},
		{name: "UnknownKeyID", haveIssuance: ServiceProviderIssuance{SigningKeyID: "other"}, expectedErr: "is not the ID of a key"},
		{name: "PublishedKeyByID", haveIssuance: ServiceProviderIssuance{SigningKeyID: "next"}, expectedErr: "is not the ID of a key"},
		{
			name:         "KeyByMethod",
			haveIssuance: ServiceProviderIssuance{SignatureMethod: dsig.ECDSASHA384SignatureMethod}, haveKey: "ecdsa", expectedMethod: dsig.ECDSASHA384SignatureMethod,
		},
		{
			name: "MethodThatAKeyListsInPlaceOfAnEarlierKeyThatDoesnt",
			haveConfigure: func(keys []saml.SigningKey) {
				keys[0].SignatureMethods = []string{dsig.RSASHA256SignatureMethod}
				keys[2].PublishOnly = false
			},
			haveIssuance: ServiceProviderIssuance{SignatureMethod: dsig.RSASHA1SignatureMethod}, haveKey: "next", expectedMethod: dsig.RSASHA1SignatureMethod,
		},
		{
			name:          "MethodOfNoKey",
			haveConfigure: func(keys []saml.SigningKey) { keys[1].PublishOnly = true },
			haveIssuance:  ServiceProviderIssuance{SignatureMethod: dsig.ECDSASHA256SignatureMethod},
			expectedErr:   "has no signing key that can be used with the signature method",
		},
		{
			name:         "KeyFromMetadata",
			haveMetadata: only(signingMethods(dsig.ECDSASHA256SignatureMethod, dsig.RSASHA256SignatureMethod)...),
			haveKey:      "ecdsa", expectedMethod: dsig.ECDSASHA256SignatureMethod,
		},
		{
			name:          "KeyOfASizeThatMetadataAllows",
			haveConfigure: func(keys []saml.SigningKey) { keys[2].PublishOnly = false },
			haveMetadata:  only(saml.SigningMethod{Algorithm: dsig.RSASHA256SignatureMethod, MinKeySize: 2048}),
			haveKey:       "next", expectedMethod: dsig.RSASHA256SignatureMethod,
		},
		{
			name:         "PublishedKeyIsNotNegotiated",
			haveMetadata: only(saml.SigningMethod{Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: 2048}),
			haveKey:      "rsa", expectedMethod: dsig.RSASHA256SignatureMethod,
		},
		{
			name: "MethodThatTheKeyIsNotUsedWithIsNotNegotiated",
			haveConfigure: func(keys []saml.SigningKey) {
				keys[0].SignatureMethods = []string{dsig.RSASHA256SignatureMethod}
				keys[1].PublishOnly = true
			},
			haveMetadata: only(signingMethods(dsig.RSASHA512SignatureMethod)...),
			haveKey:      "rsa", expectedMethod: dsig.RSASHA256SignatureMethod,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signingKeysTestIDP(t)
			issuanceFor(test, tc.haveIssuance)

			if tc.haveConfigure != nil {
				tc.haveConfigure(test.Config().SigningKeys)
			}

			if tc.haveMetadata != nil {
				issuanceMetadata(test, tc.haveMetadata)
			}

			require.NoError(t, test.IDP.CheckSigningKeys(context.Background()))

			exchange := &signingExchange{}

			signingContext, err := test.IDP.exchangeSigningContext(httptest.NewRequest(http.MethodGet, "/", nil), mustGetServiceProvider(t, test), exchange)
			if tc.expectedErr != "" {
				assert.ErrorContains(t, err, tc.expectedErr)

				w := serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
				assert.Equal(t, http.StatusInternalServerError, w.Code)
				assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expectedMethod, signingContext.GetSignatureMethodIdentifier())
			assert.Empty(t, exchange.signedWith())

			_, err = signingContext.SignString("message")
			require.NoError(t, err)
			assert.Equal(t, tc.haveKey, exchange.signedWith())

			responseEl, responseXML, id := issuanceSSO(t, test)

			expected := signingKeyCertificate(t, test, tc.haveKey)
			response, assertion, _ := issuanceSignatures(t, &test.SP, responseEl)

			for _, signature := range []*etree.Element{response, assertion} {
				assert.Equal(t, encodeCertificate(expected), signatureCertificate(t, signature))
				assert.Equal(t, tc.expectedMethod, signature.FindElement("./SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))
			}

			useIdentityProviderKeys(&test.SP, expected)
			issuanceAccept(t, &test.SP, responseXML, []string{id})
		})
	}
}

func TestIDPSigningKeyOfEachServiceProvider(t *testing.T) {
	f := newPropagationFixture(t)
	f.test.Config().SigningKeys = signingKeysTestIDP(t).Config().SigningKeys
	f.test.Config().IssuancePolicy = DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{
		spConfig(f.a).MetadataURL.String(): {SigningKeyID: "ecdsa"},
	}}

	for sp, key := range map[*samlsp.Provider]string{f.a: "ecdsa", f.b: "rsa"} {
		exchange := &signingExchange{}

		signingContext, err := f.test.IDP.exchangeSigningContext(httptest.NewRequest(http.MethodGet, "/", nil), sp.Metadata(context.Background()), exchange)
		require.NoError(t, err)

		_, err = signingContext.SignString("message")
		require.NoError(t, err)
		assert.Equal(t, key, exchange.signedWith())
	}
}

func TestIDPSignsAQueryResponseWithOneKeyWhileKeysChange(t *testing.T) {
	f := newQueryFixture(t)
	f.test.Config().SigningKeys = signingKeysTestIDP(t).Config().SigningKeys

	f.test.Config().IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: saml.NoAssertionEncryption}

	requests := make([]*http.Request, 0, 4)
	for range 4 {
		requests = append(requests, queryPost(t, authnQueryServiceTestURL, signQueryElement(t, &f.test.SP, f.authnQuery().Element())))
	}

	f.test.IDP.Config = &rotatingConfig{Config: f.test.Config()}

	seen := map[string]bool{}

	for _, r := range requests {
		w := f.serve(queryServices[1], r)
		require.Equal(t, http.StatusOK, w.Code)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(w.Body.Bytes()))

		certificates := map[string]bool{}

		signatures := doc.FindElements("//Signature")
		require.True(t, len(signatures) >= 2)

		for _, signature := range signatures {
			certificates[signatureCertificate(t, signature)] = true
			seen[signatureCertificate(t, signature)] = true
		}

		assert.Len(t, certificates, 1)
	}

	assert.Len(t, seen, 2)
}

func TestIDPMetadataPublishesTheKeyItIsSignedWithWhileKeysChange(t *testing.T) {
	test := signingKeysTestIDP(t)
	test.IDP.Config = &rotatingConfig{Config: test.Config()}

	seen := map[string]bool{}

	for range 4 {
		buf, err := test.IDP.SignedMetadata(context.Background())
		require.NoError(t, err)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(buf))

		var metadata saml.EntityDescriptor

		require.NoError(t, xml.Unmarshal(buf, &metadata))

		signedWith := signatureCertificate(t, doc.FindElement("/EntityDescriptor/Signature"))
		assert.Equal(t, []string{signedWith}, signingCertificates(t, metadata.IDPSSODescriptors[0].KeyDescriptors))

		seen[signedWith] = true
	}

	assert.Len(t, seen, 2)
}

func TestIDPCheckSigningKeys(t *testing.T) {
	ecdsaKey, ecdsaCertificate := newECDSATestKey(t, elliptic.P256())
	_, shortCertificate := newECDSATestKey(t, elliptic.P224())

	testCases := []struct {
		name     string
		have     func(keys []saml.SigningKey) []saml.SigningKey
		expected string
	}{
		{name: "Valid", have: func(keys []saml.SigningKey) []saml.SigningKey { return keys }},
		{name: "IDSThatAreEmpty", have: func(keys []saml.SigningKey) []saml.SigningKey { keys[0].ID, keys[1].ID = "", ""; return keys }},
		{name: "PublishedWithAKey", have: func(keys []saml.SigningKey) []saml.SigningKey { keys[0].PublishOnly = true; return keys }},
		{
			name:     "NoKeys",
			have:     func([]saml.SigningKey) []saml.SigningKey { return nil },
			expected: "SigningKeys has none that signs",
		},
		{
			name:     "OnlyPublishedKeys",
			have:     func(keys []saml.SigningKey) []saml.SigningKey { return keys[2:] },
			expected: "SigningKeys has none that signs",
		},
		{
			name:     "RepeatedID",
			have:     func(keys []saml.SigningKey) []saml.SigningKey { keys[2].ID = "rsa"; return keys },
			expected: `samlidp.Config.SigningKeys[2].ID: another key has the ID "rsa"`,
		},
		{
			name:     "NoCertificate",
			have:     func(keys []saml.SigningKey) []saml.SigningKey { keys[2].Certificate = nil; return keys },
			expected: "samlidp.Config.SigningKeys[2].Certificate is not set",
		},
		{
			name:     "NoSigner",
			have:     func(keys []saml.SigningKey) []saml.SigningKey { keys[1].Signer = (*ecdsa.PrivateKey)(nil); return keys },
			expected: "samlidp.Config.SigningKeys[1].Signer is not set",
		},
		{
			name:     "SignerOfAnotherCertificate",
			have:     func(keys []saml.SigningKey) []saml.SigningKey { keys[1].Signer = ecdsaKey; return keys },
			expected: "samlidp.Config.SigningKeys[1].Signer: the private key is not that of the certificate",
		},
		{
			name:     "SignerOfAnotherCertificateOfAPublishedKey",
			have:     func(keys []saml.SigningKey) []saml.SigningKey { keys[2].Signer = ecdsaKey; return keys },
			expected: "samlidp.Config.SigningKeys[2].Signer: the private key is not that of the certificate",
		},
		{
			name: "MethodOfAnotherTypeOfKey",
			have: func(keys []saml.SigningKey) []saml.SigningKey {
				keys[0].SignatureMethods = []string{dsig.ECDSASHA256SignatureMethod}
				return keys
			},
			expected: "is not a signature method of an RSA key",
		},
		{
			name:     "ShortKey",
			have:     func(keys []saml.SigningKey) []saml.SigningKey { keys[2].Certificate = shortCertificate; return keys },
			expected: "shorter than 256 bits",
		},
		{
			name: "NilIntermediate",
			have: func(keys []saml.SigningKey) []saml.SigningKey {
				keys[0].Intermediates = []*x509.Certificate{ecdsaCertificate, nil}
				return keys
			},
			expected: "samlidp.Config.SigningKeys[0].Intermediates[1] is nil",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signingKeysTestIDP(t)
			test.Config().SigningKeys = tc.have(test.Config().SigningKeys)

			err := test.IDP.CheckSigningKeys(context.Background())

			w := httptest.NewRecorder()
			test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/metadata", nil))

			if tc.expected == "" {
				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, w.Code)

				return
			}

			assert.ErrorContains(t, err, tc.expected)
			assert.Equal(t, http.StatusInternalServerError, w.Code)
		})
	}
}

func TestIDPMetadataPublishesKeysThatSignFirst(t *testing.T) {
	test := signingKeysTestIDP(t)
	keys := test.Config().SigningKeys
	test.Config().SigningKeys = []saml.SigningKey{keys[2], keys[1], keys[0], keys[2]}

	assert.Equal(t,
		[]string{encodeCertificate(keys[1].Certificate), encodeCertificate(keys[0].Certificate), encodeCertificate(keys[2].Certificate)},
		signingCertificates(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].KeyDescriptors))
}

func TestIssuanceNeverHoldsAPrivateKey(t *testing.T) {
	test := signingKeysTestIDP(t)

	var formatted []string

	test.Config().IssuancePolicy = issuancePolicyFunc(func(req IssuanceRequest) (Issuance, error) {
		formatted = append(formatted, fmt.Sprintf("%+v %#v", req.Defaults, req.Defaults))

		issuance := req.Defaults
		issuance.SigningKeyID, issuance.SignatureMethod = "rsa", ""

		return issuance, nil
	})

	req := &AuthnRequest{IDP: &test.IDP, serviceProviderMetadata: mustGetServiceProvider(t, test)}

	issuance, err := req.Issuance(nil)
	require.NoError(t, err)
	assert.Equal(t, "rsa", issuance.SigningKeyID)

	formatted = append(formatted, fmt.Sprintf("%+v %#v", issuance, issuance))

	for _, text := range formatted {
		assert.False(t, strings.Contains(text, test.Key.(*rsa.PrivateKey).D.String()))
	}
}

func TestEventDoesNotNameASigningKeyThatFailed(t *testing.T) {
	test, _ := soapLogoutTestIDP(t)
	signer := &failingSigner{Signer: test.Key}
	observer := &saml.RecordingObserver{}
	test.Config().SigningKeys[0].ID, test.Config().SigningKeys[0].Signer = "rsa", signer
	test.Config().Observer = observer

	r, _ := soapLogoutRequest(t, &test.SP, nil)
	serveSOAPLogout(test, r)

	assert.True(t, signer.calls > 0)
	require.NotEmpty(t, observer.Events())

	for _, event := range observer.Events() {
		assert.Empty(t, event.SigningKeyID)
	}
}

func TestEventsNameTheSigningKey(t *testing.T) {
	signedWith := func(t *testing.T, test *IdentityProviderTest, kind saml.EventKind) {
		t.Helper()

		for _, event := range test.Config().Observer.(*saml.RecordingObserver).Events() {
			if event.Kind == kind {
				assert.Equal(t, "rsa", event.SigningKeyID)
				assert.Contains(t, event.String(), " signing_key_id=rsa")
				assert.Contains(t, event.LogValue().String(), "signing_key_id=rsa")
				assert.Equal(t, "rsa", event.Fields()["signing_key_id"])

				return
			}
		}

		assert.Fail(t, "the event was not observed", "%s", kind)
	}

	named := func(test *IdentityProviderTest) *IdentityProviderTest {
		test.Config().SigningKeys[0].ID = "rsa"
		test.Config().Observer = &saml.RecordingObserver{}

		return test
	}

	t.Run("SingleSignOn", func(t *testing.T) {
		test := named(issuanceTestIDP(t))
		issuanceSSO(t, test)
		signedWith(t, test, saml.EventSSO)
	})

	t.Run("FailedSingleSignOn", func(t *testing.T) {
		test := named(issuanceTestIDP(t))
		test.Config().AssertionMaker = assertionMakerFunc(func(*AuthnRequest, *saml.Session) error { return errors.New("boom") })
		serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
		signedWith(t, test, saml.EventSSO)
	})

	t.Run("Query", func(t *testing.T) {
		f := newQueryFixture(t)
		named(f.test)
		f.queryAuthn(t, f.authnQuery())
		signedWith(t, f.test, saml.EventAuthnQuery)
	})

	t.Run("NameIdentifierManagement", func(t *testing.T) {
		test, _ := manageNameIDTestIDP(t)
		named(test)
		manageNameIDBindings["Redirect"](t, test, manageNameIDOptions{})
		signedWith(t, test, saml.EventNameIDManagement)
	})

	t.Run("ArtifactResolution", func(t *testing.T) {
		test, _ := artifactTestIDP(t)
		named(test)

		artifact, _ := issueTestArtifact(t, test, &test.SP)
		r, _ := artifactResolvePost(t, &test.SP, artifact, nil)
		test.IDP.ServeArtifactResolution(httptest.NewRecorder(), r)
		signedWith(t, test, saml.EventArtifactResolve)
	})

	for binding, send := range encryptedLogoutBindings {
		t.Run("LogoutOver/"+binding, func(t *testing.T) {
			test, _ := soapLogoutTestIDP(t)
			send(t, named(test), nil)
			signedWith(t, test, saml.EventLogout)
		})
	}
}

func signingKeysTestIDP(t *testing.T) *IdentityProviderTest {
	t.Helper()

	test := issuanceTestIDP(t)
	ecdsaKey, ecdsaCertificate := newECDSATestKey(t, elliptic.P256())
	next := encryptionTestPair(t, 1, "idp next")

	test.Config().SigningKeys = []saml.SigningKey{
		{ID: "rsa", Signer: test.Key, Certificate: test.Certificate},
		{ID: "ecdsa", Signer: ecdsaKey, Certificate: ecdsaCertificate},
		{ID: "next", Signer: next.Key.(*rsa.PrivateKey), Certificate: next.Certificate, PublishOnly: true},
	}

	return test
}

func signingKeyCertificate(t *testing.T, test *IdentityProviderTest, id string) *x509.Certificate {
	t.Helper()

	for _, key := range test.Config().SigningKeys {
		if key.ID == id {
			return key.Certificate
		}
	}

	require.Fail(t, "no such key")

	return nil
}

func signatureCertificate(t *testing.T, signature *etree.Element) string {
	t.Helper()

	require.NotNil(t, signature)

	certificate := signature.FindElement("./KeyInfo/X509Data/X509Certificate")
	require.NotNil(t, certificate)

	return certificate.Text()
}

type failingSigner struct {
	crypto.Signer
	calls int
}

func (s *failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	s.calls++

	return nil, errors.New("the signer is not available")
}

type rotatingConfig struct {
	*Config
	reads int
}

func (c *rotatingConfig) GetSigningKeys(_ context.Context) []saml.SigningKey {
	c.reads++

	return c.SigningKeys[c.reads%2 : c.reads%2+1]
}
