package saml

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
)

func TestIdentityProviderSigningCertificateValidityPeriod(t *testing.T) {
	for transport, send := range signedAuthnRequestTransports {
		for name, outside := range outsideValidityPeriod {
			t.Run(transport+"/"+name, func(t *testing.T) {
				test := signatureTestIDP(t)
				holdCertificatesToValidity(test)

				require.NoError(t, send(t, test, &test.SP))

				testNow = FixedClock(outside(test.SPCertificate)).Now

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
			key := test.SP.Key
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
			sp.IDPCertificate = &data
		},
		"IDPCertificateFingerprint": func(sp *ServiceProvider, cert *x509.Certificate) {
			sum, algorithm := dsigFingerprintForTest(cert), dsig.SHA256DigestMethod
			sp.IDPCertificateFingerprint, sp.IDPCertificateFingerprintAlgorithm = &sum, &algorithm
		},
		"SignatureVerifier": func(sp *ServiceProvider, _ *x509.Certificate) {
			sp.SignatureVerifier = recordingVerifier{}
		},
	}

	for pin, configure := range pins {
		for name, outside := range outsideValidityPeriod {
			t.Run("enveloped/"+pin+"/"+name, func(t *testing.T) {
				test, body := signedResponseForSP(t)
				holdCertificatesToValidity(test)

				test.SP.MaxClockSkew = 100 * 365 * 24 * time.Hour

				configure(&test.SP, test.Certificate)
				require.NoError(t, parseSignedResponse(&test.SP, body))

				testNow = FixedClock(outside(test.Certificate)).Now

				assert.ErrorContains(t, parseSignedResponse(&test.SP, body), "Cert is not valid at this time")

				test.SP.IgnoreSigningCertificateValidityPeriod = true

				assert.NoError(t, parseSignedResponse(&test.SP, body))
			})

			t.Run("redirect/"+pin+"/"+name, func(t *testing.T) {
				f := newLogoutResponseFixture(t)
				testNow = FixedClock(f.cert.NotBefore.Add(time.Hour)).Now
				f.sp.IgnoreSigningCertificateValidityPeriod = false
				f.sp.MaxClockSkew = 100 * 365 * 24 * time.Hour

				configure(&f.sp, f.cert)
				require.NoError(t, f.validate(f.signed(t, "")))

				testNow = FixedClock(outside(f.cert)).Now

				assert.Error(t, f.validate(f.signed(t, "")))

				f.sp.IgnoreSigningCertificateValidityPeriod = true

				assert.NoError(t, f.validate(f.signed(t, "")))

				f.key = newRSAKey(t)
				assert.Error(t, f.validate(f.signed(t, "")))
			})
		}
	}
}

func TestServiceProviderAcceptsRenewedCertificateOfTheSameKey(t *testing.T) {
	test, body := signedResponseForSP(t)
	test.SP.IgnoreSigningCertificateValidityPeriod = false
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

	test.SP.IgnoreSigningCertificateValidityPeriod = true
	assert.NoError(t, parseSignedResponse(&test.SP, body))

	useIdentityProviderKeys(&test.SP, other)
	assert.Error(t, parseSignedResponse(&test.SP, body))
}

func TestServiceProviderIgnoringCertificateValidityStillRefusesExpiredMetadata(t *testing.T) {
	test := newExpiringIDPTest(t)
	test.sp.IgnoreSigningCertificateValidityPeriod = true

	test.metadata.ValidUntil = test.now.Add(time.Hour)
	require.NoError(t, test.validate())

	test.metadata.ValidUntil = test.now.Add(-time.Hour)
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
	fresh := *sp
	fresh.ReplayStore = newTestReplayStore(0)

	_, err := fresh.ParseXMLResponse([]byte(body), []string{"id-request"}, fresh.AcsURL)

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

	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "renewed"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return cert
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
	sp.IDPMetadata.IDPSSODescriptors[0].KeyDescriptors = signingKeyDescriptors(certs...)
}

func useServiceProviderCertificate(test *IdentityProviderTest, cert *x509.Certificate) {
	metadata := test.SP.Metadata()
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

	request, err := sp.MakeAuthenticationRequest(signatureTestSSOURL, HTTPRedirectBinding, HTTPPostBinding)
	require.NoError(t, err)

	u, err := request.Redirect("relay", sp)
	require.NoError(t, err)

	req, err := NewIdpAuthnRequest(&test.IDP, httptest.NewRequest(http.MethodGet, u.String(), nil))
	require.NoError(t, err)

	return req.Validate()
}
