// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/xmlenc"
)

func TestSPConditionsWithoutNotOnOrAfter(t *testing.T) {
	const notOnOrAfter = "NotOnOrAfter"

	testCases := []struct {
		name     string
		have     func(assertion, conditions *etree.Element)
		expected string
	}{
		{name: "Present", have: func(_, _ *etree.Element) {}},
		{name: "Omitted", have: func(_, conditions *etree.Element) { conditions.RemoveAttr(notOnOrAfter) }},
		{
			name: "OmittedWithNotBefore",
			have: func(_, conditions *etree.Element) {
				conditions.RemoveAttr(notOnOrAfter)
				conditions.RemoveAttr("NotBefore")
			},
		},
		{
			name: "OmittedNotYetValid",
			have: func(_, conditions *etree.Element) {
				conditions.RemoveAttr(notOnOrAfter)
				conditions.CreateAttr("NotBefore", saml.RelaxedTime{Time: testNow().Add(time.Hour)}.String())
			},
			expected: "assertion Conditions is not yet valid",
		},
		{
			name: "OmittedWithExpiredSubjectConfirmation",
			have: func(assertion, conditions *etree.Element) {
				conditions.RemoveAttr(notOnOrAfter)
				assertion.FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData").CreateAttr(notOnOrAfter, saml.RelaxedTime{Time: testNow().Add(-time.Hour)}.String())
			},
			expected: "assertion SubjectConfirmationData is expired",
		},
		{
			name:     "Empty",
			have:     func(_, conditions *etree.Element) { conditions.CreateAttr(notOnOrAfter, "") },
			expected: "assertion Conditions has an empty NotOnOrAfter",
		},
		{
			name:     "ZeroTime",
			have:     func(_, conditions *etree.Element) { conditions.CreateAttr(notOnOrAfter, "0001-01-01T00:00:00Z") },
			expected: "assertion Conditions is expired",
		},
		{
			name:     "WhiteSpace",
			have:     func(_, conditions *etree.Element) { conditions.CreateAttr(notOnOrAfter, " ") },
			expected: "assertion Conditions has an empty NotOnOrAfter",
		},
		{
			name: "Expired",
			have: func(_, conditions *etree.Element) {
				conditions.CreateAttr(notOnOrAfter, saml.RelaxedTime{Time: testNow().Add(-time.Hour)}.String())
			},
			expected: "assertion Conditions is expired",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)

			el := test.assertion(t, "id-assertion", loginRequestID)
			tc.have(el, el.FindElement("./Conditions"))

			assertion, err := test.parse(t, test.response(t, loginRequestID, el), loginRequestID)
			if tc.expected != "" {
				require.Error(t, err)
				assert.Nil(t, assertion)
				assert.ErrorContains(t, privateError(err), tc.expected)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, "id-assertion", assertion.ID)
		})
	}
}

func TestSPEmptyPossibleRequestID(t *testing.T) {
	testCases := []struct {
		name         string
		have         []string
		idpInitiated bool
		inResponseTo string
		expected     string
	}{
		{name: "UnsolicitedWithEmptyID", have: []string{""}, expected: "`InResponseTo` does not match"},
		{name: "UnsolicitedWithEmptyIDAmongOthers", have: []string{loginRequestID, ""}, expected: "`InResponseTo` does not match"},
		{name: "UnsolicitedWithNoID", expected: "`InResponseTo` does not match"},
		{name: "UnsolicitedAllowed", have: []string{""}, idpInitiated: true},
		{name: "UnsolicitedAllowedWithNoID", idpInitiated: true},
		{name: "SolicitedWithEmptyIDAmongOthers", have: []string{"", loginRequestID}, inResponseTo: loginRequestID},
		{name: "SolicitedWithEmptyID", have: []string{""}, inResponseTo: loginRequestID, expected: "`InResponseTo` does not match"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)
			spConfig(test.sp).AllowIDPInitiated = tc.idpInitiated

			assertion, err := test.parse(t, test.response(t, tc.inResponseTo, test.assertion(t, "id-assertion", tc.inResponseTo)), tc.have...)
			if tc.expected != "" {
				require.ErrorIs(t, err, saml.ErrInResponseToMismatch)
				assert.Nil(t, assertion)
				assert.ErrorContains(t, privateError(err), tc.expected)

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, assertion)
		})
	}

	t.Run("AssertionOfAResponseThatIsNotChecked", func(t *testing.T) {
		test := newLoginResponseTest(t)
		spConfig(test.sp).ValidateRequestID = func(saml.Response, []string) error { return nil }

		_, err := test.parse(t, test.response(t, "", test.assertion(t, "id-assertion", "")), "")
		require.ErrorIs(t, err, saml.ErrInResponseToMismatch)
		assert.ErrorContains(t, privateError(err), "assertion SubjectConfirmation")
	})
}

func TestSPConfirmationThatIsNotYetValid(t *testing.T) {
	testCases := []struct {
		name     string
		have     []time.Duration
		expected bool
	}{
		{name: "Past", have: []time.Duration{-time.Minute}, expected: true},
		{name: "Now", have: []time.Duration{0}, expected: true},
		{name: "Future", have: []time.Duration{time.Hour}},
		{name: "OneOfTwo", have: []time.Duration{time.Hour, -time.Minute}, expected: true},
		{name: "BothOfTwo", have: []time.Duration{time.Hour, 2 * time.Hour}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)

			el := test.assertion(t, "id-assertion", loginRequestID)
			subject := el.FindElement("./Subject")
			confirmation := subject.FindElement("./SubjectConfirmation")
			subject.RemoveChild(confirmation)

			for _, offset := range tc.have {
				another := confirmation.Copy()
				another.FindElement("./SubjectConfirmationData").CreateAttr("NotBefore", saml.RelaxedTime{Time: testNow().Add(offset)}.String())
				subject.AddChild(another)
			}

			assertion, err := test.parse(t, test.response(t, loginRequestID, el), loginRequestID)
			if tc.expected {
				require.NoError(t, privateError(err))
				assert.NotNil(t, assertion)

				return
			}

			require.ErrorIs(t, err, saml.ErrResponseNotYetValid)
			assert.Nil(t, assertion)
		})
	}
}

func TestSPResponseAndAssertionAnswerTheSameRequest(t *testing.T) {
	const other = "id-other-request"

	testCases := []struct {
		name         string
		response     string
		have         []string
		idpInitiated bool
		validate     func(saml.Response, []string) error
		expected     bool
	}{
		{name: "Same", response: loginRequestID, have: []string{loginRequestID}, expected: true},
		{name: "SameOther", response: other, have: []string{other}, expected: true},
		{name: "Different", response: loginRequestID, have: []string{other}},
		{name: "SameAmongConfirmations", response: loginRequestID, have: []string{other, loginRequestID}, expected: true},
		{name: "DifferentWithIDPInitiated", response: loginRequestID, have: []string{other}, idpInitiated: true},
		{name: "OnlyTheResponse", response: loginRequestID, have: []string{""}},
		{name: "OnlyTheResponseWithIDPInitiated", response: loginRequestID, have: []string{""}, idpInitiated: true},
		{name: "OnlyTheAssertionWithIDPInitiated", have: []string{loginRequestID}, idpInitiated: true},
		{name: "NeitherWithIDPInitiated", have: []string{""}, idpInitiated: true, expected: true},
		{
			name:     "DifferentWithValidateRequestID",
			response: "id-from-elsewhere",
			have:     []string{loginRequestID},
			validate: func(saml.Response, []string) error { return nil },
			expected: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)
			spConfig(test.sp).AllowIDPInitiated = tc.idpInitiated
			spConfig(test.sp).ValidateRequestID = tc.validate

			el := test.assertion(t, "id-assertion", tc.have[0])
			for _, inResponseTo := range tc.have[1:] {
				confirmation := el.FindElement("./Subject/SubjectConfirmation").Copy()
				confirmation.FindElement("./SubjectConfirmationData").CreateAttr("InResponseTo", inResponseTo)
				el.FindElement("./Subject").AddChild(confirmation)
			}

			assertion, err := test.parse(t, test.response(t, tc.response, el), loginRequestID, other)
			if !tc.expected {
				require.ErrorIs(t, err, saml.ErrInResponseToMismatch)
				assert.Nil(t, assertion)

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, assertion)
		})
	}

	t.Run("ExpiredConfirmationOfTheSameRequest", func(t *testing.T) {
		test := newLoginResponseTest(t)

		el := test.assertion(t, "id-expired", other)
		confirmation := el.FindElement("./Subject/SubjectConfirmation").Copy()
		data := confirmation.FindElement("./SubjectConfirmationData")
		data.CreateAttr("InResponseTo", loginRequestID)
		data.CreateAttr("NotOnOrAfter", saml.RelaxedTime{Time: testNow().Add(-time.Hour)}.String())
		el.FindElement("./Subject").AddChild(confirmation)

		_, err := test.parse(t, test.response(t, loginRequestID, el), loginRequestID, other)
		require.ErrorIs(t, err, saml.ErrInResponseToMismatch)
	})
}

func TestSPRecordsEveryAssertionOfAResponse(t *testing.T) {
	setup := func(t *testing.T) (test *loginResponseTest, first, second *etree.Element) {
		t.Helper()

		test = newLoginResponseTest(t)

		return test, test.sign(t, test.assertion(t, "id-first", loginRequestID)), test.sign(t, test.assertion(t, "id-second", loginRequestID))
	}

	testCases := []struct {
		name string
		have func(first, second *etree.Element) *etree.Element
	}{
		{name: "First", have: func(first, _ *etree.Element) *etree.Element { return first }},
		{name: "Second", have: func(_, second *etree.Element) *etree.Element { return second }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, first, second := setup(t)

			assertion, err := test.parse(t, test.response(t, loginRequestID, first.Copy(), second.Copy()), loginRequestID)
			require.NoError(t, err)
			assert.Equal(t, "id-first", assertion.ID)

			assertion, err = test.parse(t, test.unsignedResponse(t, loginRequestID, tc.have(first, second)), loginRequestID)
			assertReplayed(t, assertion, err)
		})
	}

	t.Run("SecondWasUsedBefore", func(t *testing.T) {
		test, first, second := setup(t)

		_, err := test.parse(t, test.unsignedResponse(t, loginRequestID, second.Copy()), loginRequestID)
		require.NoError(t, err)

		assertion, err := test.parse(t, test.response(t, loginRequestID, first.Copy(), second), loginRequestID)
		assertReplayed(t, assertion, err)

		assertion, err = test.parse(t, test.unsignedResponse(t, loginRequestID, first), loginRequestID)
		require.NoError(t, err)
		assert.Equal(t, "id-first", assertion.ID)
	})

	t.Run("StoreFails", func(t *testing.T) {
		test, first, second := setup(t)

		store := newRecordingReplayStore()
		store.err = errors.New("the store is down")
		spStore(test.sp).ReplayStore = store

		_, err := test.parse(t, test.response(t, loginRequestID, first.Copy(), second.Copy()), loginRequestID)
		require.ErrorIs(t, err, saml.ErrServerError)
		assert.Equal(t, 2, store.calls())
		assert.True(t, slices.IsSorted(store.keys))

		store.err = nil

		_, err = test.parse(t, test.response(t, loginRequestID, first, second), loginRequestID)
		require.NoError(t, err)
	})

	t.Run("RefusedAssertionIsNotRecorded", func(t *testing.T) {
		test, first, _ := setup(t)

		store := newRecordingReplayStore()
		spStore(test.sp).ReplayStore = store

		refused := test.assertion(t, "id-refused", loginRequestID)
		refused.FindElement("./Conditions/AudienceRestriction/Audience").SetText("https://other.example.com")

		_, err := test.parse(t, test.response(t, loginRequestID, refused, first), loginRequestID)
		require.NoError(t, err)
		assert.Equal(t, 1, store.calls())
	})
}

func TestSPRequiresAuthnStatement(t *testing.T) {
	testCases := []struct {
		name string
		// have is whether each assertion of the response has an AuthnStatement.
		have         []bool
		idpInitiated bool
		expected     string
	}{
		{name: "Present", have: []bool{true}, expected: "id-0"},
		{name: "Missing", have: []bool{false}},
		{name: "MissingUnsolicited", have: []bool{false}, idpInitiated: true},
		{name: "MissingInAll", have: []bool{false, false}},
		{name: "OnlyInTheFirst", have: []bool{true, false}, expected: "id-0"},
		{name: "OnlyInTheSecond", have: []bool{false, true}, expected: "id-1"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)

			inResponseTo := loginRequestID
			if tc.idpInitiated {
				spConfig(test.sp).AllowIDPInitiated, inResponseTo = true, ""
			}

			assertions := make([]*etree.Element, 0, len(tc.have))

			for i, authenticated := range tc.have {
				el := test.assertion(t, "id-"+strconv.Itoa(i), inResponseTo)
				if !authenticated {
					el.RemoveChild(el.FindElement("./AuthnStatement"))
				}

				assertions = append(assertions, el)
			}

			assertion, err := test.parse(t, test.response(t, inResponseTo, assertions...), loginRequestID)
			if tc.expected == "" {
				require.ErrorIs(t, err, saml.ErrInvalidResponse)
				assert.Nil(t, assertion)
				assert.EqualError(t, privateError(err), "the assertion has no AuthnStatement")

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, assertion.ID)
		})
	}
}

// loginResponseTest makes signed responses to a service provider, with assertions that a test can change first.
type loginResponseTest struct {
	sp        *Provider
	template  *saml.Assertion
	signature *dsig.SigningContext
}

func newLoginResponseTest(t *testing.T) *loginResponseTest {
	t.Helper()

	setTestNow(t, time.Now().UTC().Truncate(time.Second))

	key, certificate := newECDSATestKey(t, elliptic.P256())

	signature, err := dsig.NewSigningContext(key, [][]byte{certificate.Raw})
	require.NoError(t, err)

	signature.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")

	sp, template := clockSkewAssertion(testNow())
	template.Subject.NameID = &saml.NameID{Value: "alice"}
	template.AuthnStatements = []saml.AuthnStatement{{AuthnInstant: saml.RelaxedTime{Time: testNow()}, SessionIndex: "session"}}

	spStore(sp).IDPMetadata.IDPSSODescriptors = []saml.IDPSSODescriptor{{SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{
		KeyDescriptors: []saml.KeyDescriptor{{Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
			X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(certificate.Raw)}},
		}}}},
	}}}}

	return &loginResponseTest{sp: sp, template: template, signature: signature}
}

// assertion returns an assertion that is valid and isn't signed. An empty inResponseTo leaves the attribute out.
func (r *loginResponseTest) assertion(t *testing.T, id, inResponseTo string) *etree.Element {
	t.Helper()

	r.template.ID = id
	r.template.Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo = inResponseTo

	el, err := r.template.Element()
	require.NoError(t, err)

	return el
}

// sign returns el with a signature of the identity provider.
func (r *loginResponseTest) sign(t *testing.T, el *etree.Element) *etree.Element {
	t.Helper()

	signed, err := r.signature.SignEnveloped(el)
	require.NoError(t, err)

	return signed
}

// response returns a signed response with the assertions. An empty inResponseTo leaves the attribute out.
func (r *loginResponseTest) response(t *testing.T, inResponseTo string, assertions ...*etree.Element) *etree.Element {
	t.Helper()

	return r.sign(t, r.unsignedResponse(t, inResponseTo, assertions...))
}

func (r *loginResponseTest) statusResponse(id, inResponseTo, destination string) saml.StatusResponseType {
	return saml.StatusResponseType{
		ID: id, Version: "2.0", InResponseTo: inResponseTo, IssueInstant: saml.RelaxedTime{Time: testNow()}, Destination: destination,
		Issuer: &saml.Issuer{Value: spStore(r.sp).IDPMetadata.EntityID},
		Status: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
	}
}

func (r *loginResponseTest) unsignedResponse(t *testing.T, inResponseTo string, assertions ...*etree.Element) *etree.Element {
	t.Helper()

	response := &saml.Response{StatusResponseType: r.statusResponse("id-response", inResponseTo, spConfig(r.sp).AcsURL.String())}

	el, err := response.Element()
	require.NoError(t, err)

	for _, assertion := range assertions {
		el.AddChild(assertion)
	}

	return el
}

func (r *loginResponseTest) parse(t *testing.T, response *etree.Element, possibleRequestIDs ...string) (*saml.Assertion, error) {
	t.Helper()

	verified, err := r.sp.ParseXMLResponse(context.Background(), elementDocument(t, response), possibleRequestIDs, spConfig(r.sp).AcsURL)

	return verified.Assertion(), err
}

// artifactResponse returns an ArtifactResponse that answers loginRequestID with the response, and isn't signed.
func (r *loginResponseTest) artifactResponse(t *testing.T, response *etree.Element) *etree.Element {
	t.Helper()

	message := &saml.ArtifactResponse{StatusResponseType: r.statusResponse("id-artifact-response", artifactResolveID, "")}

	el, err := message.Element()
	require.NoError(t, err)

	el.AddChild(response)

	return el
}

// logoutResponse returns a LogoutResponse that answers loginRequestID, and isn't signed.
func (r *loginResponseTest) logoutResponse(t *testing.T) *etree.Element {
	t.Helper()

	spConfig(r.sp).SloURL = mustParseURL("https://sp.example.com/slo")

	return (&saml.LogoutResponse{
		ID: "id-logout-response", Version: "2.0", InResponseTo: loginRequestID, IssueInstant: saml.RelaxedTime{Time: testNow()},
		Destination: spConfig(r.sp).SloURL.String(), Issuer: &saml.Issuer{Value: spStore(r.sp).IDPMetadata.EntityID},
		Status: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
	}).Element()
}

func (r *loginResponseTest) parseArtifact(t *testing.T, artifactResponse *etree.Element) (*saml.Assertion, error) {
	t.Helper()

	verified, err := r.sp.ParseXMLArtifactResponse(context.Background(), soapEnvelopeOf(t, artifactResponse), []string{loginRequestID}, artifactResolveID)

	return verified.Assertion(), err
}

// encrypt returns the assertion in an EncryptedAssertion, to a key that the service provider gets.
func (r *loginResponseTest) encrypt(t *testing.T, assertion *etree.Element) *etree.Element {
	t.Helper()

	pair := encryptionTestPair(t, 0, "sp.example.com")
	spConfig(r.sp).EncryptionKey, spConfig(r.sp).EncryptionCertificate = pair.Key, pair.Certificate

	encrypter := xmlenc.OAEP()
	encrypter.BlockCipher = xmlenc.AES128GCM

	encrypted, err := (&samlcore.ElementEncrypter{Certificate: pair.Certificate, Encrypter: encrypter}).Encrypt("EncryptedAssertion", assertion)
	require.NoError(t, err)

	return encrypted
}

// parseSimpleSigned parses the response with a signature of the HTTP-POST-SimpleSign binding.
func (r *loginResponseTest) parseSimpleSigned(t *testing.T, response *etree.Element) (*saml.Assertion, error) {
	t.Helper()

	message := elementDocument(t, response)

	signature, err := samlcore.SignSimple(r.signature, "SAMLResponse", message, "")
	require.NoError(t, err)

	verified, err := r.sp.parseXMLResponse(context.Background(), message, samlcore.DetachedSignature{Simple: signature, Message: message}, []string{loginRequestID}, spConfig(r.sp).AcsURL)

	return verified.Assertion(), err
}

func (r *loginResponseTest) parseLogout(t *testing.T, logoutResponse *etree.Element) error {
	t.Helper()

	return r.sp.ValidateLogoutResponseForm(context.Background(), base64.StdEncoding.EncodeToString(elementDocument(t, logoutResponse)), []string{loginRequestID})
}

func soapEnvelopeOf(t *testing.T, message *etree.Element) []byte {
	t.Helper()

	envelope := etree.NewElement("soap:Envelope")
	envelope.CreateAttr("xmlns:soap", "http://schemas.xmlsoap.org/soap/envelope/")
	envelope.CreateElement("soap:Body").AddChild(message)

	return elementDocument(t, envelope)
}
