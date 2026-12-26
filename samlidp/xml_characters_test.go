package samlidp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

const invalidXMLCharacter = "has a character that XML does not allow, or is not valid UTF-8"

// Two users whose names differ only in such a character would be the same user to the service provider.
func TestAssertionWithInvalidXMLCharacterIsNotIssued(t *testing.T) {
	signings := map[string]saml.ResponseSigning{
		"signed response and assertion": saml.SignResponseAndAssertion,
		"signed assertion":              saml.SignAssertion,
		"signed response":               saml.SignResponse,
	}

	encryptions := map[string]saml.AssertionEncryption{"plaintext": saml.NoAssertionEncryption, "encrypted": saml.RequireAssertionEncryption}

	sessions := map[string]func(session *saml.Session, value string){
		"NameID":         func(session *saml.Session, value string) { session.NameID = value },
		"UserName":       func(session *saml.Session, value string) { session.UserName = value },
		"group":          func(session *saml.Session, value string) { session.Groups = []string{"users", value} },
		"session index":  func(session *saml.Session, value string) { session.Index = value },
		"attribute name": func(session *saml.Session, value string) { session.CustomAttributes = []saml.Attribute{{Name: value}} },
		"attribute value": func(session *saml.Session, value string) {
			session.CustomAttributes = []saml.Attribute{{Name: "a", Values: []saml.AttributeValue{{Value: value}}}}
		},
		"attribute NameID": func(session *saml.Session, value string) {
			session.CustomAttributes = []saml.Attribute{{Name: "a", Values: []saml.AttributeValue{{NameID: &saml.NameID{NameQualifier: value}}}}}
		},
	}

	for signingName, signing := range signings {
		for encryptionName, encryption := range encryptions {
			for sessionName, set := range sessions {
				t.Run(signingName+"/"+encryptionName+"/"+sessionName, func(t *testing.T) {
					respond := func(value string) error {
						test := NewIdentityProviderTest(t, applyKey)
						test.Config().AttributeReleasePolicy = releaseEveryAttribute
						store := &testAssertionStore{}
						test.Store().AssertionStore = store
						test.Config().IssuancePolicy = issuancePolicyFunc(func(req IssuanceRequest) (Issuance, error) {
							issuance := req.Defaults
							issuance.Sign, issuance.AssertionEncryption = signing, encryption

							return issuance, nil
						})

						req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), `<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com/saml2/metadata</Issuer>`))
						require.NoError(t, err)

						// The metadata of the fixture has every assertion signed, which SignResponse would then do too.
						wantAssertionsSigned := false
						req.spSSODescriptor.WantAssertionsSigned = &wantAssertionsSigned

						session := &saml.Session{ID: "session", NameID: "bob", NameIDFormat: string(saml.EmailAddressNameIDFormat), UserName: "bob"}
						set(session, value)
						require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(t.Context(), req, session))

						issuance, err := req.Issuance(session)
						require.NoError(t, err)
						require.Equal(t, signing, issuance.Sign)

						err = req.MakeResponse()
						if err != nil {
							assert.Nil(t, req.responseEl)
							assert.Empty(t, store.assertions, "an assertion that is refused is not saved")
						} else {
							assert.Len(t, store.assertions, 1)
						}

						return err
					}

					require.NoError(t, respond("bob"))

					for _, value := range []string{"bob\x01", "bob\xff"} {
						assert.ErrorContains(t, respond(value), invalidXMLCharacter)
					}
				})
			}
		}
	}
}

func TestSPDoesNotSendUnsignedQueryWithInvalidXMLCharacter(t *testing.T) {
	f := newAttributeQueryFixture(t)
	spConfig(f.sp).Key, spConfig(f.sp).SignatureMethod = nil, ""

	for _, value := range []string{"bob\x01", "bob\xff"} {
		_, err := f.sp.QueryAttributes(t.Context(), saml.NameID{Value: value})
		require.ErrorIs(t, err, saml.ErrAttributeQuery)
	}

	assert.Empty(t, f.requests)
}
