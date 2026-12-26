package saml

import (
	"context"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const invalidXMLCharacter = "has a character that XML does not allow, or is not valid UTF-8"

func TestIsXMLCharacters(t *testing.T) {
	for _, s := range []string{"", "bob", "a\tb\nc\rd", " ", "\u007f", "\u0085", "é", "\ud7ff", "\ue000", "\ufffd", "\U00010000", "\U0010ffff"} {
		assert.True(t, isXMLCharacters(s), "%q", s)
	}

	for _, s := range []string{
		"\x00", "bob\x01", "\x08", "\x0b", "\x0c", "\x0e", "\x1f", "\ufffe", "\uffff",
		"bob\xff", "\xc3", "\xed\xa0\x80", "\xc0\x80", "\xf4\x90\x80\x80",
	} {
		assert.False(t, isXMLCharacters(s), "%q", s)
	}
}

func TestCheckXMLCharacters(t *testing.T) {
	el := etree.NewElement("a:b")
	el.CreateAttr("k", "v")
	child := el.CreateElement("c")
	child.SetText("text")
	require.NoError(t, checkXMLCharacters(el))

	child.SetText("secret\x01")
	require.EqualError(t, checkXMLCharacters(el), "the text of the element c "+invalidXMLCharacter)

	child.SetText("text")
	child.CreateAttr("p:k", "secret\xff")
	require.EqualError(t, checkXMLCharacters(el), "the attribute p:k of the element c "+invalidXMLCharacter)
}

// Two users whose names differ only in such a character would be the same user to the service provider.
func TestAssertionWithInvalidXMLCharacterIsNotIssued(t *testing.T) {
	signings := map[string]ResponseSigning{
		"signed response and assertion": SignResponseAndAssertion,
		"signed assertion":              SignAssertion,
		"signed response":               SignResponse,
	}

	encryptions := map[string]AssertionEncryption{"plaintext": NoAssertionEncryption, "encrypted": RequireAssertionEncryption}

	sessions := map[string]func(session *Session, value string){
		"NameID":         func(session *Session, value string) { session.NameID = value },
		"UserName":       func(session *Session, value string) { session.UserName = value },
		"group":          func(session *Session, value string) { session.Groups = []string{"users", value} },
		"session index":  func(session *Session, value string) { session.Index = value },
		"attribute name": func(session *Session, value string) { session.CustomAttributes = []Attribute{{Name: value}} },
		"attribute value": func(session *Session, value string) {
			session.CustomAttributes = []Attribute{{Name: "a", Values: []AttributeValue{{Value: value}}}}
		},
		"attribute NameID": func(session *Session, value string) {
			session.CustomAttributes = []Attribute{{Name: "a", Values: []AttributeValue{{NameID: &NameID{NameQualifier: value}}}}}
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

						session := &Session{ID: "session", NameID: "bob", NameIDFormat: string(EmailAddressNameIDFormat), UserName: "bob"}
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

func TestMessageWithInvalidXMLCharacterIsNotSent(t *testing.T) {
	message := (&LogoutRequest{NameID: &NameID{Value: "bob\x01"}}).Element()

	_, err := redirectURLWithContext("https://sp.example.com/slo", "SAMLRequest", message, "", nil)
	require.ErrorContains(t, err, invalidXMLCharacter)

	_, _, err = postBindingForm(nil, HTTPPostBinding, "SAMLRequest", message, "")
	require.ErrorContains(t, err, invalidXMLCharacter)

	_, err = (&elementEncrypter{}).encryptNameID(&NameID{Value: "bob\x01"})
	require.ErrorContains(t, err, invalidXMLCharacter)
}

func TestSPDoesNotMakeUnsignedMessageWithInvalidXMLCharacter(t *testing.T) {
	for name, send := range map[string]func(sp *ServiceProvider, value string) error{
		"LogoutRequest": func(sp *ServiceProvider, value string) error {
			_, err := sp.MakePostLogoutRequest(context.Background(), value, "")

			return err
		},
		"LogoutRequest with a session index": func(sp *ServiceProvider, value string) error {
			_, err := sp.MakeSessionLogoutRequest(context.Background(), "https://idp.example.com/slo", NameID{Value: "bob"}, value)

			return err
		},
		"LogoutResponse": func(sp *ServiceProvider, value string) error {
			_, err := sp.MakePostLogoutResponse(context.Background(), value, "")

			return err
		},
		"AuthnRequest": func(sp *ServiceProvider, value string) error {
			spConfig(sp).RequestedAuthnContext = &RequestedAuthnContext{AuthnContextClassRefs: []string{value}}
			_, err := sp.MakePostAuthenticationRequest(context.Background(), "")

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			sp := &ServiceProvider{Store: &ServiceProviderStore{
				IDPMetadata: &EntityDescriptor{IDPSSODescriptors: []IDPSSODescriptor{{
					SSODescriptor:        SSODescriptor{SingleLogoutServices: []Endpoint{{Binding: HTTPPostBinding, Location: "https://idp.example.com/slo"}}},
					SingleSignOnServices: []Endpoint{{Binding: HTTPPostBinding, Location: "https://idp.example.com/sso"}},
				}}},
			}, Config: &ServiceProviderConfig{
				EntityID: "https://sp.example.com",
			}}

			require.NoError(t, send(sp, "bob"))

			for _, value := range []string{"bob\x01", "bob\xff"} {
				assert.ErrorContains(t, send(sp, value), invalidXMLCharacter)
			}
		})
	}
}

func TestSPDoesNotSendUnsignedQueryWithInvalidXMLCharacter(t *testing.T) {
	f := newAttributeQueryFixture(t)
	spConfig(f.sp).Key, spConfig(f.sp).SignatureMethod = nil, ""

	for _, value := range []string{"bob\x01", "bob\xff"} {
		_, err := f.sp.QueryAttributes(t.Context(), NameID{Value: value})
		require.ErrorIs(t, err, ErrAttributeQuery)
	}

	assert.Empty(t, f.requests)
}
