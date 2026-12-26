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

// derAcceptedFrom accepts DER signatures from one service provider only.
type derAcceptedFrom struct {
	*Config

	entityID string
}

func (c derAcceptedFrom) GetAcceptDERSignatures(ctx context.Context) bool {
	serviceProvider := ServiceProviderFromContext(ctx)

	return serviceProvider != nil && serviceProvider.EntityID == c.entityID
}

// rawToDER returns the signature of a P-256 key, which is r||s in base64, in DER.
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

func TestIDPAcceptsDERSignatureOnlyWhenConfigured(t *testing.T) {
	for name, send := range map[string]func(t *testing.T, test *IdentityProviderTest, key *ecdsa.PrivateKey) error{
		"HTTP-Redirect": func(t *testing.T, test *IdentityProviderTest, key *ecdsa.PrivateKey) error {
			return validateURL(t, test, ecdsaRedirectURL(t, test, key, func(_, _ *big.Int, digest []byte) []byte {
				der, err := ecdsa.SignASN1(rand.Reader, key, digest)
				require.NoError(t, err)

				return der
			}))
		},
		"HTTP-POST": func(t *testing.T, test *IdentityProviderTest, _ *ecdsa.PrivateKey) error {
			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(signedPostBody(t, &test.SP, nil)))
			envelopedInDER(t, doc.Root())

			return validatePost(t, test, elementBytes(t, doc.Root()))
		},
		"HTTP-POST-SimpleSign": func(t *testing.T, test *IdentityProviderTest, key *ecdsa.PrivateKey) error {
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
		},
		"SOAP": func(t *testing.T, test *IdentityProviderTest, _ *ecdsa.PrivateKey) error {
			el, _ := soapLogoutRequestElement(t, &test.SP, nil)
			envelopedInDER(t, el)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(elementBytes(t, el)))

			r, err := http.NewRequest(http.MethodPost, soapLogoutTestURL, nil)
			require.NoError(t, err)

			_, _, err = test.IDP.verifySOAPRequester(r, doc.Root(), spConfig(&test.SP).MetadataURL.String())

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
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
			assert.ErrorIs(t, send(t, test, key), saml.ErrInvalidSignature)

			test.Config().AcceptDERSignatures = true
			assert.NoError(t, send(t, test, key))

			config := test.Config()
			config.AcceptDERSignatures = false

			test.IDP.Config = derAcceptedFrom{config, spConfig(&test.SP).MetadataURL.String()}
			assert.NoError(t, send(t, test, key))

			test.IDP.Config = derAcceptedFrom{config, "https://other.example.com/metadata"}
			assert.ErrorIs(t, send(t, test, key), saml.ErrInvalidSignature)
		})
	}
}

// The encoding is all that is relaxed: the signature must still be made with a key of the service provider.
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
