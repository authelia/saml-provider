package samlidp

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/url"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestIDPAcceptsDERSignatureOnlyWhenConfigured(t *testing.T) {
	testCases := []struct {
		name string
		have func(t *testing.T, test *IdentityProviderTest, key *ecdsa.PrivateKey) error
	}{
		{name: "HTTPRedirect", have: func(t *testing.T, test *IdentityProviderTest, key *ecdsa.PrivateKey) error {
			return validateURL(t, test, ecdsaRedirectURL(t, test, key, func(_, _ *big.Int, digest []byte) []byte {
				der, err := ecdsa.SignASN1(rand.Reader, key, digest)
				require.NoError(t, err)

				return der
			}))
		}},
		{name: "HTTPPOST", have: func(t *testing.T, test *IdentityProviderTest, _ *ecdsa.PrivateKey) error {
			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(signedPostBody(t, &test.SP, nil)))
			envelopedInDER(t, doc.Root())

			return validatePost(t, test, elementBytes(t, doc.Root()))
		}},
		{name: "HTTPPOSTSimpleSign", have: func(t *testing.T, test *IdentityProviderTest, key *ecdsa.PrivateKey) error {
			message := simpleSignAuthnRequest(t, test, nil)
			digest := sha256.Sum256([]byte("SAMLRequest=" + message + "&SigAlg=" + dsig.ECDSASHA256SignatureMethod))
			der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
			require.NoError(t, err)

			form := url.Values{
				"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(message))},
				"SigAlg":      {dsig.ECDSASHA256SignatureMethod},
				"Signature":   {base64.StdEncoding.EncodeToString(der)},
			}

			req, err := NewAuthnRequest(&test.IDP, postForm(signatureTestSSOURL, form))
			require.NoError(t, err)

			return req.Validate()
		}},
		{name: "SOAP", have: func(t *testing.T, test *IdentityProviderTest, _ *ecdsa.PrivateKey) error {
			el, _ := soapLogoutRequestElement(t, &test.SP, nil)
			envelopedInDER(t, el)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(elementBytes(t, el)))

			r, err := http.NewRequest(http.MethodPost, soapLogoutTestURL, nil)
			require.NoError(t, err)

			_, _, err = test.IDP.verifySOAPRequester(r, doc.Root(), spConfig(&test.SP).MetadataURL.String())

			return err
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setup := func() (*IdentityProviderTest, *ecdsa.PrivateKey) {
				test := signatureTestIDP(t)
				key := ecdsaServiceProvider(t, test)
				spConfig(&test.SP).Key = key
				spConfig(&test.SP).SignatureMethod = dsig.ECDSASHA256SignatureMethod
				spConfig(&test.SP).SendUnsignedAuthnRequests = false

				useServiceProviderMetadata(test, test.SP.Metadata(context.Background()))

				return test, key
			}

			test, key := setup()
			assert.ErrorIs(t, tc.have(t, test, key), saml.ErrInvalidSignature)

			test.Config().AcceptDERSignatures = true
			assert.NoError(t, tc.have(t, test, key))

			config := test.Config()
			config.AcceptDERSignatures = false

			test.IDP.Config = derAcceptedFrom{config, spConfig(&test.SP).MetadataURL.String()}
			assert.NoError(t, tc.have(t, test, key))

			test.IDP.Config = derAcceptedFrom{config, "https://other.example.com/metadata"}
			assert.ErrorIs(t, tc.have(t, test, key), saml.ErrInvalidSignature)
		})
	}
}

func TestIDPRefusesDERSignatureOfAnotherKey(t *testing.T) {
	test := signatureTestIDP(t)
	ecdsaServiceProvider(t, test)
	test.Config().AcceptDERSignatures = true
	useServiceProviderMetadata(test, test.SP.Metadata(context.Background()))

	other := NewIdentityProviderTest(t)
	key := ecdsaServiceProvider(t, other)

	target := ecdsaRedirectURL(t, test, key, func(_, _ *big.Int, digest []byte) []byte {
		der, err := ecdsa.SignASN1(rand.Reader, key, digest)
		require.NoError(t, err)

		return der
	})

	assert.ErrorIs(t, validateURL(t, test, target), saml.ErrInvalidSignature)
}

type derAcceptedFrom struct {
	*Config

	entityID string
}

func (c derAcceptedFrom) GetAcceptDERSignatures(ctx context.Context) bool {
	serviceProvider := ServiceProviderFromContext(ctx)

	return serviceProvider != nil && serviceProvider.EntityID == c.entityID
}

func rawToDER(t *testing.T, encoded string) string {
	t.Helper()

	raw, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	require.Len(t, raw, 64)

	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])})
	require.NoError(t, err)

	return base64.StdEncoding.EncodeToString(der)
}

func envelopedInDER(t *testing.T, el *etree.Element) {
	t.Helper()

	value := el.FindElement("./Signature/SignatureValue")
	require.NotNil(t, value)
	value.SetText(rawToDER(t, value.Text()))
}
