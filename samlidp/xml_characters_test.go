package samlidp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestAssertionWithInvalidXMLCharacterIsNotIssued(t *testing.T) {
	testCases := []struct {
		name string
		have saml.ResponseSigning
	}{
		{name: "SignedResponseAndAssertion", have: saml.SignResponseAndAssertion},
		{name: "SignedAssertion", have: saml.SignAssertion},
		{name: "SignedResponse", have: saml.SignResponse},
	}

	encryptionTestCases := []struct {
		name string
		have saml.AssertionEncryption
	}{{name: "Plaintext", have: saml.NoAssertionEncryption}, {name: "Encrypted", have: saml.RequireAssertionEncryption}}

	sessionTestCases := []struct {
		name string
		have func(session *saml.Session, value string)
	}{
		{name: "NameID", have: func(session *saml.Session, value string) { session.NameID = value }},
		{name: "UserName", have: func(session *saml.Session, value string) { session.UserName = value }},
		{name: "Group", have: func(session *saml.Session, value string) { session.Groups = []string{"users", value} }},
		{name: "SessionIndex", have: func(session *saml.Session, value string) { session.Index = value }},
		{name: "AttributeName", have: func(session *saml.Session, value string) { session.CustomAttributes = []saml.Attribute{{Name: value}} }},
		{name: "AttributeValue", have: func(session *saml.Session, value string) {
			session.CustomAttributes = []saml.Attribute{{Name: "a", Values: []saml.AttributeValue{{Value: value}}}}
		}},
		{name: "AttributeNameID", have: func(session *saml.Session, value string) {
			session.CustomAttributes = []saml.Attribute{{Name: "a", Values: []saml.AttributeValue{{NameID: &saml.NameID{NameQualifier: value}}}}}
		}},
	}

	for _, signing := range testCases {
		for _, encryption := range encryptionTestCases {
			for _, tc := range sessionTestCases {
				t.Run(signing.name+"/"+encryption.name+"/"+tc.name, func(t *testing.T) {
					respond := func(value string) error {
						test := NewIdentityProviderTest(t, applyKey)
						test.Config().AttributeReleasePolicy = releaseEveryAttribute
						store := &testAssertionStore{}
						test.Store().AssertionStore = store
						test.Config().IssuancePolicy = issuancePolicyFunc(func(req IssuanceRequest) (Issuance, error) {
							issuance := req.Defaults
							issuance.Sign, issuance.AssertionEncryption = signing.have, encryption.have

							return issuance, nil
						})

						req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), `<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com/saml2/metadata</Issuer>`))
						require.NoError(t, err)

						wantAssertionsSigned := false
						req.spSSODescriptor.WantAssertionsSigned = &wantAssertionsSigned

						session := &saml.Session{ID: "session", NameID: "bob", NameIDFormat: string(saml.EmailAddressNameIDFormat), UserName: "bob"}
						tc.have(session, value)
						require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(t.Context(), req, session))

						issuance, err := req.Issuance(session)
						require.NoError(t, err)
						require.Equal(t, signing.have, issuance.Sign)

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
