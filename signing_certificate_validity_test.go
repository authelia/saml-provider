// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/testcert"
)

func TestIdentityProviderSigningCertificateValidityPeriod(t *testing.T) {
	for transport, send := range signedAuthnRequestTransports {
		for name, outside := range outsideValidityPeriod {
			t.Run(transport+"/"+name, func(t *testing.T) {
				test := signatureTestIDP(t)
				holdCertificatesToValidity(test)

				require.NoError(t, send(t, test, &test.SP))

				setTestNow(t, outside(test.SPCertificate))

				assert.Error(t, send(t, test, &test.SP))

				test.Config().IgnoreSigningCertificateValidityPeriod = true

				assert.NoError(t, send(t, test, &test.SP))

				other := serviceProviderWithOtherKey(t, test)
				assert.Error(t, send(t, test, &other))
			})
		}
	}
}

func TestIdentityProviderAcceptsRenewedCertificateOfTheSameKey(t *testing.T) {
	for transport, send := range signedAuthnRequestTransports {
		t.Run(transport, func(t *testing.T) {
			test := signatureTestIDP(t)
			holdCertificatesToValidity(test)

			now := testNow()
			key := spConfig(&test.SP).Key
			useServiceProviderCertificate(test, certificateOfKey(t, key, now.Add(-time.Hour), now.Add(time.Hour)))

			assert.NoError(t, send(t, test, &test.SP))

			other := serviceProviderWithOtherKey(t, test)
			assert.Error(t, send(t, test, &other))

			useServiceProviderCertificate(test, certificateOfKey(t, key, now.Add(-2*time.Hour), now.Add(-time.Hour)))

			assert.Error(t, send(t, test, &test.SP))

			test.Config().IgnoreSigningCertificateValidityPeriod = true

			assert.NoError(t, send(t, test, &test.SP))
		})
	}
}

func TestServiceProviderSigningCertificateValidityPeriod(t *testing.T) {
	pins := map[string]func(*ServiceProvider, *x509.Certificate){
		"metadata": func(*ServiceProvider, *x509.Certificate) {},
		"IDPCertificate": func(sp *ServiceProvider, cert *x509.Certificate) {
			data := base64.StdEncoding.EncodeToString(cert.Raw)
			spConfig(sp).IDPCertificate = &data
		},
		"IDPCertificateFingerprint": func(sp *ServiceProvider, cert *x509.Certificate) {
			sum, algorithm := dsigFingerprintForTest(cert), dsig.SHA256DigestMethod
			spConfig(sp).IDPCertificateFingerprint, spConfig(sp).IDPCertificateFingerprintAlgorithm = &sum, &algorithm
		},
		"SignatureVerifier": func(sp *ServiceProvider, _ *x509.Certificate) {
			spConfig(sp).SignatureVerifier = recordingVerifier{}
		},
	}

	for pin, configure := range pins {
		for name, outside := range outsideValidityPeriod {
			t.Run("enveloped/"+pin+"/"+name, func(t *testing.T) {
				test, body := signedResponseForSP(t)
				holdCertificatesToValidity(test)

				spConfig(&test.SP).MaxClockSkew = 100 * 365 * 24 * time.Hour

				configure(&test.SP, test.Certificate)
				require.NoError(t, parseSignedResponse(&test.SP, body))

				setTestNow(t, outside(test.Certificate))

				assert.ErrorContains(t, parseSignedResponse(&test.SP, body), "Cert is not valid at this time")

				spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = true

				assert.NoError(t, parseSignedResponse(&test.SP, body))
			})

			t.Run("redirect/"+pin+"/"+name, func(t *testing.T) {
				f := newLogoutResponseFixture(t)
				setTestNow(t, f.cert.NotBefore.Add(time.Hour))
				spConfig(&f.sp).IgnoreSigningCertificateValidityPeriod = false
				spConfig(&f.sp).MaxClockSkew = 100 * 365 * 24 * time.Hour

				configure(&f.sp, f.cert)
				require.NoError(t, f.validate(f.signed(t, "")))

				setTestNow(t, outside(f.cert))

				assert.Error(t, f.validate(f.signed(t, "")))

				spConfig(&f.sp).IgnoreSigningCertificateValidityPeriod = true

				assert.NoError(t, f.validate(f.signed(t, "")))

				f.key = newRSAKey(t)
				assert.Error(t, f.validate(f.signed(t, "")))
			})
		}
	}
}

func TestServiceProviderAcceptsRenewedCertificateOfTheSameKey(t *testing.T) {
	test, body := signedResponseForSP(t)
	spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = false
	now := testNow()
	key := test.Config().SigningKeys[0].Signer
	valid := certificateOfKey(t, key, now.Add(-time.Hour), now.Add(time.Hour))
	expired := certificateOfKey(t, key, now.Add(-2*time.Hour), now.Add(-time.Hour))
	other := certificateOfKey(t, newRSAKey(t), now.Add(-time.Hour), now.Add(time.Hour))

	useIdentityProviderKeys(&test.SP, valid)
	assert.NoError(t, parseSignedResponse(&test.SP, body))

	useIdentityProviderKeys(&test.SP, other, valid)
	assert.NoError(t, parseSignedResponse(&test.SP, body))

	useIdentityProviderKeys(&test.SP, valid, other)
	assert.NoError(t, parseSignedResponse(&test.SP, body))

	useIdentityProviderKeys(&test.SP, other)
	assert.Error(t, parseSignedResponse(&test.SP, body))

	useIdentityProviderKeys(&test.SP, expired, other)
	assert.Error(t, parseSignedResponse(&test.SP, body))

	spConfig(&test.SP).IgnoreSigningCertificateValidityPeriod = true
	assert.NoError(t, parseSignedResponse(&test.SP, body))

	useIdentityProviderKeys(&test.SP, other)
	assert.Error(t, parseSignedResponse(&test.SP, body))
}

func TestServiceProviderIgnoringCertificateValidityStillRefusesExpiredMetadata(t *testing.T) {
	test := newExpiringIDPTest(t)
	spConfig(&test.sp).IgnoreSigningCertificateValidityPeriod = true

	test.metadata.ValidUntil = RelaxedTime{Time: test.now.Add(time.Hour)}
	require.NoError(t, test.validate())

	test.metadata.ValidUntil = RelaxedTime{Time: test.now.Add(-time.Hour)}
	assert.ErrorIs(t, test.validate(), ErrIDPMetadataExpired)
}

func TestServiceProviderVerifiesSignatureWithoutKeyInfoWithAnyKey(t *testing.T) {
	test, body := signedResponseForSP(t)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(body))

	signature := doc.Root().FindElement("./Signature")
	require.NotNil(t, signature)
	require.NotNil(t, signature.RemoveChild(signature.FindElement("./KeyInfo")))

	body = mustString(t, doc)
	other := certificateOfKey(t, newRSAKey(t), test.Certificate.NotBefore, test.Certificate.NotAfter)

	useIdentityProviderKeys(&test.SP, other, test.Certificate)
	assert.NoError(t, parseSignedResponse(&test.SP, body))

	useIdentityProviderKeys(&test.SP, other, other)
	assert.Error(t, parseSignedResponse(&test.SP, body))
}

func TestMetadataVerifierHoldsItsCertificatesToTheirValidityPeriod(t *testing.T) {
	test, verifier := metadataSigningTest(t)
	key := test.Config().SigningKeys[0].Signer
	now := testNow()
	signed, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)

	verifier.Certificates = []*x509.Certificate{certificateOfKey(t, key, now.Add(-time.Hour), now.Add(time.Hour))}
	_, err = verifier.Verify(signed)
	require.NoError(t, err)

	verifier.Certificates = []*x509.Certificate{certificateOfKey(t, key, now.Add(-2*time.Hour), now.Add(-time.Hour))}
	_, err = verifier.Verify(signed)
	assert.ErrorContains(t, err, "Cert is not valid at this time")
}

func parseSignedResponse(sp *ServiceProvider, body string) error {
	fresh := *cloneSP(sp)
	spStore(&fresh).ReplayStore = newTestReplayStore(0)

	_, err := fresh.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&fresh).AcsURL)

	return privateError(err)
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return key
}

func certificateOfKey(t *testing.T, key crypto.Signer, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()

	return testcert.New(t, key, testcert.SerialNumber(2), testcert.CommonName("renewed"), testcert.Validity(notBefore, notAfter))
}

func signingKeyDescriptors(certs ...*x509.Certificate) []KeyDescriptor {
	descriptors := make([]KeyDescriptor, 0, len(certs))

	for _, cert := range certs {
		descriptors = append(descriptors, KeyDescriptor{
			Use: "signing",
			KeyInfo: KeyInfo{X509Data: X509Data{X509Certificates: []X509Certificate{
				{Data: base64.StdEncoding.EncodeToString(cert.Raw)},
			}}},
		})
	}

	return descriptors
}

func useIdentityProviderKeys(sp *ServiceProvider, certs ...*x509.Certificate) {
	spStore(sp).IDPMetadata.IDPSSODescriptors[0].KeyDescriptors = signingKeyDescriptors(certs...)
}

func useServiceProviderCertificate(test *IdentityProviderTest, cert *x509.Certificate) {
	metadata := test.SP.Metadata(context.Background())
	metadata.SPSSODescriptors[0].KeyDescriptors = signingKeyDescriptors(cert)

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (RegisteredServiceProvider, error) { return metadata, nil },
	}
}

func sendSimpleSigned(t *testing.T, test *IdentityProviderTest, sp *ServiceProvider) error {
	t.Helper()

	form := simpleSignedForm(t, sp, "SAMLRequest", simpleSignAuthnRequest(t, test, nil), "relay")

	req, err := NewIdpAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
	require.NoError(t, err)

	return req.Validate()
}

func sendSignedRedirect(t *testing.T, test *IdentityProviderTest, sp *ServiceProvider) error {
	t.Helper()

	request, err := sp.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, HTTPRedirectBinding, HTTPPostBinding)
	require.NoError(t, err)

	u, err := sp.RedirectURL(context.Background(), request, "relay")
	require.NoError(t, err)

	req, err := NewIdpAuthnRequest(&test.IDP, httptest.NewRequest(http.MethodGet, u.String(), nil))
	require.NoError(t, err)

	return req.Validate()
}
