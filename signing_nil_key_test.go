package saml

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
)

func TestIDPSigningRefusesNilKeys(t *testing.T) {
	testCases := []struct {
		name  string
		apply func(*testing.T, *IdentityProviderTest)
		err   string
	}{
		{"typed-nil rsa key", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().Key = (*rsa.PrivateKey)(nil)
		}, "no signing key"},
		{"typed-nil ecdsa key", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().Key = (*ecdsa.PrivateKey)(nil)
		}, "no signing key"},
		{"typed-nil signer and no key", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().Key, test.Config().Signer = nil, (*rsa.PrivateKey)(nil)
		}, "no signing key"},
		{"typed-nil custom key", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().Key = (*wrappedSigner)(nil)
		}, "no signing key"},
		{"typed-nil custom signer and no key", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().Key, test.Config().Signer = nil, (*wrappedSigner)(nil)
		}, "no signing key"},
		{"nil func signer and no key", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().Key, test.Config().Signer = nil, funcSigner(nil)
		}, "no signing key"},
		{"no key and no signer", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().Key, test.Config().Signer = nil, nil
		}, "no signing key"},
		{"nil certificate", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().Certificate = nil
		}, "IdentityProviderConfig.Certificate is not set"},
		{"nil intermediate", func(_ *testing.T, test *IdentityProviderTest) {
			test.Config().Intermediates = []*x509.Certificate{nil}
		}, "IdentityProviderConfig.Intermediates[0] is nil"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			tc.apply(t, test)

			require.NotPanics(t, func() {
				_, err := test.IDP.signingContext(context.Background())
				assert.ErrorContains(t, err, tc.err)
			})

			require.NotPanics(t, func() {
				_, err := test.IDP.SignedMetadata(context.Background())
				assert.ErrorContains(t, err, tc.err)
			})

			require.NotPanics(t, func() {
				_ = test.IDP.defaultSignatureMethod(context.Background())
				_, _ = test.IDP.negotiatedSigningKey(context.Background())
			})
		})
	}
}

func TestIDPMakeResponseRefusesTypedNilKey(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	req := IdpAuthnRequest{
		Now:           testNow(),
		IDP:           &test.IDP,
		RequestBuffer: golden.Get(t, "TestIDPMakeResponse_request_buffer"),
	}
	req.HTTPRequest = httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", nil)
	require.NoError(t, req.Validate())
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &Session{ID: "f00df00df00d", NameID: "alice"}))

	test.Config().Key = (*rsa.PrivateKey)(nil)

	require.NotPanics(t, func() {
		assert.ErrorContains(t, req.MakeResponse(), "no signing key")
	})
}

func TestIDPTypedNilSignerFallsBackToKey(t *testing.T) {
	for name, signer := range map[string]crypto.Signer{
		"rsa":    (*rsa.PrivateKey)(nil),
		"custom": (*wrappedSigner)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().Signer = signer

			require.NotPanics(t, func() {
				_, err := test.IDP.signingContext(context.Background())
				assert.NoError(t, err)
			})
		})
	}
}

func TestIDPCustomSignerSigns(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	key, ok := test.Config().Key.(crypto.Signer)
	require.True(t, ok)

	test.Config().Key = nil

	for name, signer := range map[string]crypto.Signer{
		"pointer": &wrappedSigner{key},
		"struct":  wrappedSigner{key},
		"func":    funcSigner(func() crypto.Signer { return key }),
	} {
		t.Run(name, func(t *testing.T) {
			test.Config().Signer = signer

			_, err := test.IDP.SignedMetadata(context.Background())
			assert.NoError(t, err)
		})
	}
}

func TestGetSigningContextRefusesNilKeys(t *testing.T) {
	test := NewServiceProviderTest(t)

	testCases := []struct {
		name string
		sp   ServiceProvider
		err  string
	}{
		{"typed-nil rsa key", ServiceProvider{Clock: testClock{}, Key: (*rsa.PrivateKey)(nil), Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}, "ServiceProvider.Key is not set"},
		{"typed-nil ecdsa key", ServiceProvider{Clock: testClock{}, Key: (*ecdsa.PrivateKey)(nil), Certificate: test.Certificate, SignatureMethod: dsig.ECDSASHA256SignatureMethod}, "ServiceProvider.Key is not set"},
		{"typed-nil custom key", ServiceProvider{Clock: testClock{}, Key: (*wrappedSigner)(nil), Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}, "ServiceProvider.Key is not set"},
		{"nil key", ServiceProvider{Clock: testClock{}, Certificate: test.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}, "ServiceProvider.Key is not set"},
		{"nil certificate", ServiceProvider{Clock: testClock{}, Key: test.Key, SignatureMethod: dsig.RSASHA256SignatureMethod}, "ServiceProvider.Certificate is not set"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, err := GetSigningContext(&tc.sp)
				assert.ErrorContains(t, err, tc.err)
			})

			sp := tc.sp
			sp.MetadataURL = mustParseURL("https://sp.example.com/saml2/metadata")
			sp.AcsURL = mustParseURL("https://sp.example.com/saml2/acs")

			require.NotPanics(t, func() {
				assert.ErrorContains(t, sp.SignAuthnRequest(&AuthnRequest{ID: "id-1", Version: "2.0"}), tc.err)
				assert.ErrorContains(t, sp.SignLogoutRequest(&LogoutRequest{ID: "id-1", Version: "2.0"}), tc.err)
			})
		})
	}
}

func TestSPTypedNilKeyDoesNotDecrypt(t *testing.T) {
	test := NewServiceProviderTest(t)

	encrypted, err := testElementEncrypter(t).encryptNameID(&testEncryptedNameID)
	require.NoError(t, err)

	for name, key := range map[string]crypto.Signer{
		"rsa":   (*rsa.PrivateKey)(nil),
		"ecdsa": (*ecdsa.PrivateKey)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			sp := ServiceProvider{Clock: testClock{}, Key: key, Certificate: test.Certificate, MetadataURL: mustParseURL(encryptedElementRecipient)}

			require.NotPanics(t, func() {
				decrypter, err := sp.elementDecrypter(true)
				require.NoError(t, err)
				assert.Empty(t, decrypter.keys)

				_, err = decrypter.decryptNameID(encrypted)
				assert.Error(t, err)
			})
		})
	}
}

type wrappedSigner struct{ crypto.Signer }

type funcSigner func() crypto.Signer

func (f funcSigner) Public() crypto.PublicKey { return f().Public() }

func (f funcSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return f().Sign(rand, digest, opts)
}
