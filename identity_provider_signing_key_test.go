// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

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

	"authelia.com/provider/saml/internal/dsig"
)

func TestIDPSelectsSigningKey(t *testing.T) {
	only := func(methods ...SigningMethod) func(*SPSSODescriptor) {
		return func(descriptor *SPSSODescriptor) { descriptor.Extensions = &Extensions{SigningMethods: methods} }
	}

	for name, tc := range map[string]struct {
		issuance  ServiceProviderIssuance
		configure func(keys []SigningKey)
		metadata  func(*SPSSODescriptor)
		key       string
		method    string
		err       string
	}{
		"first key by default": {key: "rsa", method: dsig.RSASHA256SignatureMethod},
		"first method of the first key": {
			configure: func(keys []SigningKey) {
				keys[0].SignatureMethods = []string{dsig.RSASHA512SignatureMethod, dsig.RSASHA256SignatureMethod}
			},
			key: "rsa", method: dsig.RSASHA512SignatureMethod,
		},
		"key by id": {
			issuance: ServiceProviderIssuance{SigningKeyID: "ecdsa"}, key: "ecdsa", method: dsig.ECDSASHA256SignatureMethod,
		},
		"key by id negotiates its method": {
			issuance: ServiceProviderIssuance{SigningKeyID: "ecdsa"},
			metadata: only(signingMethods(dsig.RSASHA256SignatureMethod, dsig.ECDSASHA512SignatureMethod)...),
			key:      "ecdsa", method: dsig.ECDSASHA512SignatureMethod,
		},
		"key by id is used although its method is not listed": {
			issuance: ServiceProviderIssuance{SigningKeyID: "ecdsa"},
			metadata: only(signingMethods(dsig.RSASHA512SignatureMethod)...),
			key:      "ecdsa", method: dsig.ECDSASHA256SignatureMethod,
		},
		"key by id and its method": {
			issuance: ServiceProviderIssuance{SigningKeyID: "ecdsa", SignatureMethod: dsig.ECDSASHA384SignatureMethod},
			key:      "ecdsa", method: dsig.ECDSASHA384SignatureMethod,
		},
		"key by id and a method of another key": {
			issuance: ServiceProviderIssuance{SigningKeyID: "ecdsa", SignatureMethod: dsig.RSASHA256SignatureMethod},
			err:      "can't be used with the signature method",
		},
		"unknown key id":      {issuance: ServiceProviderIssuance{SigningKeyID: "other"}, err: "is not the ID of a key"},
		"published key by id": {issuance: ServiceProviderIssuance{SigningKeyID: "next"}, err: "is not the ID of a key"},
		"key by method": {
			issuance: ServiceProviderIssuance{SignatureMethod: dsig.ECDSASHA384SignatureMethod}, key: "ecdsa", method: dsig.ECDSASHA384SignatureMethod,
		},
		"method that a key lists in place of an earlier key that doesn't": {
			configure: func(keys []SigningKey) {
				keys[0].SignatureMethods = []string{dsig.RSASHA256SignatureMethod}
				keys[2].PublishOnly = false
			},
			issuance: ServiceProviderIssuance{SignatureMethod: dsig.RSASHA1SignatureMethod}, key: "next", method: dsig.RSASHA1SignatureMethod,
		},
		"method of no key": {
			configure: func(keys []SigningKey) { keys[1].PublishOnly = true },
			issuance:  ServiceProviderIssuance{SignatureMethod: dsig.ECDSASHA256SignatureMethod},
			err:       "has no signing key that can be used with the signature method",
		},
		"key from metadata": {
			metadata: only(signingMethods(dsig.ECDSASHA256SignatureMethod, dsig.RSASHA256SignatureMethod)...),
			key:      "ecdsa", method: dsig.ECDSASHA256SignatureMethod,
		},
		"key of a size that metadata allows": {
			configure: func(keys []SigningKey) { keys[2].PublishOnly = false },
			metadata:  only(SigningMethod{Algorithm: dsig.RSASHA256SignatureMethod, MinKeySize: 2048}),
			key:       "next", method: dsig.RSASHA256SignatureMethod,
		},
		"published key is not negotiated": {
			metadata: only(SigningMethod{Algorithm: dsig.RSASHA512SignatureMethod, MinKeySize: 2048}),
			key:      "rsa", method: dsig.RSASHA256SignatureMethod,
		},
		"method that the key is not used with is not negotiated": {
			configure: func(keys []SigningKey) {
				keys[0].SignatureMethods = []string{dsig.RSASHA256SignatureMethod}
				keys[1].PublishOnly = true
			},
			metadata: only(signingMethods(dsig.RSASHA512SignatureMethod)...),
			key:      "rsa", method: dsig.RSASHA256SignatureMethod,
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := signingKeysTestIDP(t)
			issuanceFor(test, tc.issuance)

			if tc.configure != nil {
				tc.configure(test.Config().SigningKeys)
			}

			if tc.metadata != nil {
				issuanceMetadata(test, tc.metadata)
			}

			require.NoError(t, test.IDP.CheckSigningKeys(context.Background()))

			exchange := &signingExchange{}

			signingContext, err := test.IDP.exchangeSigningContext(httptest.NewRequest(http.MethodGet, "/", nil), mustGetServiceProvider(t, test), exchange)
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)

				w := serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
				assert.Equal(t, http.StatusInternalServerError, w.Code)
				assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.method, signingContext.GetSignatureMethodIdentifier())
			assert.Empty(t, exchange.signedWith())

			_, err = signingContext.SignString("message")
			require.NoError(t, err)
			assert.Equal(t, tc.key, exchange.signedWith())

			responseEl, responseXML, id := issuanceSSO(t, test)

			expected := signingKeyCertificate(t, test, tc.key)
			response, assertion, _ := issuanceSignatures(t, &test.SP, responseEl)

			for _, signature := range []*etree.Element{response, assertion} {
				assert.Equal(t, encodeCertificate(expected), signatureCertificate(t, signature))
				assert.Equal(t, tc.method, signature.FindElement("./SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))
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

	for sp, key := range map[*ServiceProvider]string{f.a: "ecdsa", f.b: "rsa"} {
		exchange := &signingExchange{}

		signingContext, err := f.test.IDP.exchangeSigningContext(httptest.NewRequest(http.MethodGet, "/", nil), sp.Metadata(context.Background()), exchange)
		require.NoError(t, err)

		_, err = signingContext.SignString("message")
		require.NoError(t, err)
		assert.Equal(t, key, exchange.signedWith())
	}
}

func TestIDPSignsAResponseWithOneKeyWhileKeysChange(t *testing.T) {
	test := signingKeysTestIDP(t)
	test.IDP.Config = &rotatingConfig{IdentityProviderConfig: test.Config()}

	seen := map[string]bool{}

	for range 4 {
		responseEl, _, _ := issuanceSSO(t, test)
		response, assertion, _ := issuanceSignatures(t, &test.SP, responseEl)

		assert.Equal(t, signatureCertificate(t, response), signatureCertificate(t, assertion))

		seen[signatureCertificate(t, response)] = true
	}

	assert.Len(t, seen, 2)
}

func TestIDPSignsAQueryResponseWithOneKeyWhileKeysChange(t *testing.T) {
	f := newQueryFixture(t)
	f.test.Config().SigningKeys = signingKeysTestIDP(t).Config().SigningKeys

	f.test.Config().IssuancePolicy = DefaultIssuancePolicy{AssertionEncryption: NoAssertionEncryption}

	requests := make([]*http.Request, 0, 4)
	for range 4 {
		requests = append(requests, queryPost(t, authnQueryServiceTestURL, signQueryElement(t, &f.test.SP, f.authnQuery().Element())))
	}

	f.test.IDP.Config = &rotatingConfig{IdentityProviderConfig: f.test.Config()}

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
	test.IDP.Config = &rotatingConfig{IdentityProviderConfig: test.Config()}

	seen := map[string]bool{}

	for range 4 {
		buf, err := test.IDP.SignedMetadata(context.Background())
		require.NoError(t, err)

		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(buf))

		var metadata EntityDescriptor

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

	for name, tc := range map[string]struct {
		configure func(keys []SigningKey) []SigningKey
		err       string
	}{
		"valid":                {configure: func(keys []SigningKey) []SigningKey { return keys }},
		"ids that are empty":   {configure: func(keys []SigningKey) []SigningKey { keys[0].ID, keys[1].ID = "", ""; return keys }},
		"published with a key": {configure: func(keys []SigningKey) []SigningKey { keys[0].PublishOnly = true; return keys }},
		"no keys": {
			configure: func([]SigningKey) []SigningKey { return nil },
			err:       "SigningKeys has none that signs",
		},
		"only published keys": {
			configure: func(keys []SigningKey) []SigningKey { return keys[2:] },
			err:       "SigningKeys has none that signs",
		},
		"repeated id": {
			configure: func(keys []SigningKey) []SigningKey { keys[2].ID = "rsa"; return keys },
			err:       `IdentityProviderConfig.SigningKeys[2].ID: another key has the ID "rsa"`,
		},
		"no certificate": {
			configure: func(keys []SigningKey) []SigningKey { keys[2].Certificate = nil; return keys },
			err:       "IdentityProviderConfig.SigningKeys[2].Certificate is not set",
		},
		"no signer": {
			configure: func(keys []SigningKey) []SigningKey { keys[1].Signer = (*ecdsa.PrivateKey)(nil); return keys },
			err:       "IdentityProviderConfig.SigningKeys[1].Signer is not set",
		},
		"signer of another certificate": {
			configure: func(keys []SigningKey) []SigningKey { keys[1].Signer = ecdsaKey; return keys },
			err:       "IdentityProviderConfig.SigningKeys[1].Signer: the private key is not that of the certificate",
		},
		"signer of another certificate of a published key": {
			configure: func(keys []SigningKey) []SigningKey { keys[2].Signer = ecdsaKey; return keys },
			err:       "IdentityProviderConfig.SigningKeys[2].Signer: the private key is not that of the certificate",
		},
		"method of another type of key": {
			configure: func(keys []SigningKey) []SigningKey {
				keys[0].SignatureMethods = []string{dsig.ECDSASHA256SignatureMethod}
				return keys
			},
			err: "is not a signature method of an RSA key",
		},
		"short key": {
			configure: func(keys []SigningKey) []SigningKey { keys[2].Certificate = shortCertificate; return keys },
			err:       "shorter than 256 bits",
		},
		"nil intermediate": {
			configure: func(keys []SigningKey) []SigningKey {
				keys[0].Intermediates = []*x509.Certificate{ecdsaCertificate, nil}
				return keys
			},
			err: "IdentityProviderConfig.SigningKeys[0].Intermediates[1] is nil",
		},
	} {
		t.Run(name, func(t *testing.T) {
			test := signingKeysTestIDP(t)
			test.Config().SigningKeys = tc.configure(test.Config().SigningKeys)

			err := test.IDP.CheckSigningKeys(context.Background())

			w := httptest.NewRecorder()
			test.IDP.ServeMetadata(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/metadata", nil))

			if tc.err == "" {
				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, w.Code)

				return
			}

			assert.ErrorContains(t, err, tc.err)
			assert.Equal(t, http.StatusInternalServerError, w.Code)
		})
	}
}

func TestIDPMetadataPublishesKeysThatSignFirst(t *testing.T) {
	test := signingKeysTestIDP(t)
	keys := test.Config().SigningKeys
	test.Config().SigningKeys = []SigningKey{keys[2], keys[1], keys[0], keys[2]}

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

	req := &IdpAuthnRequest{IDP: &test.IDP, serviceProviderMetadata: mustGetServiceProvider(t, test)}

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
	observer := &RecordingObserver{}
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
	signedWith := func(t *testing.T, test *IdentityProviderTest, kind EventKind) {
		t.Helper()

		for _, event := range test.Config().Observer.(*RecordingObserver).Events() {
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
		test.Config().Observer = &RecordingObserver{}

		return test
	}

	t.Run("single sign-on", func(t *testing.T) {
		test := named(issuanceTestIDP(t))
		issuanceSSO(t, test)
		signedWith(t, test, EventSSO)
	})

	t.Run("failed single sign-on", func(t *testing.T) {
		test := named(issuanceTestIDP(t))
		test.Config().AssertionMaker = assertionMakerFunc(func(*IdpAuthnRequest, *Session) error { return errors.New("boom") })
		serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
		signedWith(t, test, EventSSO)
	})

	t.Run("query", func(t *testing.T) {
		f := newQueryFixture(t)
		named(f.test)
		f.queryAuthn(t, f.authnQuery())
		signedWith(t, f.test, EventAuthnQuery)
	})

	t.Run("name identifier management", func(t *testing.T) {
		test, _ := manageNameIDTestIDP(t)
		named(test)
		manageNameIDBindings["redirect"](t, test, manageNameIDOptions{})
		signedWith(t, test, EventNameIDManagement)
	})

	t.Run("artifact resolution", func(t *testing.T) {
		test, _ := artifactTestIDP(t)
		named(test)

		artifact, _ := issueTestArtifact(t, test, &test.SP)
		r, _ := artifactResolvePost(t, &test.SP, artifact, nil)
		test.IDP.ServeArtifactResolution(httptest.NewRecorder(), r)
		signedWith(t, test, EventArtifactResolve)
	})

	for binding, send := range encryptedLogoutBindings {
		t.Run("logout over "+binding, func(t *testing.T) {
			test, _ := soapLogoutTestIDP(t)
			send(t, named(test), nil)
			signedWith(t, test, EventLogout)
		})
	}
}

func signingKeysTestIDP(t *testing.T) *IdentityProviderTest {
	t.Helper()

	test := issuanceTestIDP(t)
	ecdsaKey, ecdsaCertificate := newECDSATestKey(t, elliptic.P256())
	next := encryptionTestPair(t, 1, "idp next")

	test.Config().SigningKeys = []SigningKey{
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
	*IdentityProviderConfig
	reads int
}

func (c *rotatingConfig) GetSigningKeys(_ context.Context) []SigningKey {
	c.reads++

	return c.SigningKeys[c.reads%2 : c.reads%2+1]
}
