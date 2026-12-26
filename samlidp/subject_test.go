// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestServeSSOAcceptsMatchingSubject(t *testing.T) {
	email := string(saml.EmailAddressNameIDFormat)
	testCases := []struct {
		name string
		have *saml.Subject
	}{
		{name: "Value", have: &saml.Subject{NameID: &saml.NameID{Value: "alice"}}},
		{name: "Format", have: &saml.Subject{NameID: &saml.NameID{Format: email, Value: "alice"}}},
		{name: "UnspecifiedFormat", have: &saml.Subject{NameID: &saml.NameID{Format: string(saml.UnspecifiedNameIDFormat), Value: "alice"}}},
		{name: "UnspecifiedFormat20", have: &saml.Subject{NameID: &saml.NameID{Format: unspecifiedNameIDFormat20, Value: "alice"}}},
		{name: "Qualifiers", have: &saml.Subject{NameID: &saml.NameID{
			NameQualifier:   "https://idp.example.com/saml/metadata",
			SPNameQualifier: "https://sp.example.com/saml2/metadata",
			Value:           "alice",
		}}},
		{name: "BearerConfirmation", have: &saml.Subject{NameID: &saml.NameID{Value: "alice"}, SubjectConfirmations: bearer()}},
		{name: "OneOfTheConfirmations", have: &saml.Subject{NameID: &saml.NameID{Value: "alice"}, SubjectConfirmations: append(
			[]saml.SubjectConfirmation{{Method: holderOfKeyMethod}}, bearer()...)}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			w := serveSSOWithSubject(t, test, subjectSession(), tc.have)
			assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, saml.StatusSuccess)
		})
	}
}

func TestServeSSORejectsOtherSubject(t *testing.T) {
	testCases := []struct {
		name string
		have *saml.Subject
	}{
		{name: "OtherValue", have: &saml.Subject{NameID: &saml.NameID{Value: "bob"}}},
		{name: "OtherFormat", have: &saml.Subject{NameID: &saml.NameID{Format: string(saml.PersistentNameIDFormat), Value: "alice"}}},
		{name: "OtherNameQualifier", have: &saml.Subject{NameID: &saml.NameID{NameQualifier: "https://other.example.com", Value: "alice"}}},
		{name: "OtherSPQualifier", have: &saml.Subject{NameID: &saml.NameID{SPNameQualifier: "https://other.example.com", Value: "alice"}}},
		{name: "SPProvidedID", have: &saml.Subject{NameID: &saml.NameID{SPProvidedID: "a1", Value: "alice"}}},
		{name: "NoIdentifier", have: &saml.Subject{SubjectConfirmations: bearer()}},
		{name: "EmptyValue", have: &saml.Subject{NameID: &saml.NameID{}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			w := serveSSOWithSubject(t, test, subjectSession(), tc.have)
			assertAuthnFailed(t, subjectResponse(t, w))
		})
	}
}

func TestServeSSOMatchesSubjectConfirmation(t *testing.T) {
	data := func(d saml.SubjectConfirmationData) func() []saml.SubjectConfirmation {
		return func() []saml.SubjectConfirmation {
			return []saml.SubjectConfirmation{{Method: samlcore.BearerSubjectConfirmationMethod, SubjectConfirmationData: &d}}
		}
	}
	at := func(offset time.Duration, set func(*saml.SubjectConfirmationData, time.Time)) func() []saml.SubjectConfirmation {
		return func() []saml.SubjectConfirmation {
			var d saml.SubjectConfirmationData
			set(&d, testNow().Add(offset))

			return data(d)()
		}
	}
	notOnOrAfter := func(d *saml.SubjectConfirmationData, t time.Time) { d.NotOnOrAfter = saml.RelaxedTime{Time: t} }

	notBefore := func(d *saml.SubjectConfirmationData, t time.Time) { d.NotBefore = saml.RelaxedTime{Time: t} }
	testCases := []struct {
		name     string
		have     func() []saml.SubjectConfirmation
		expected bool
	}{
		{"Recipient", data(saml.SubjectConfirmationData{Recipient: "https://sp.example.com/saml2/acs"}), true},
		{"LaterNotOnOrAfter", at(time.Hour, notOnOrAfter), true},
		{"HolderOfKey", func() []saml.SubjectConfirmation { return []saml.SubjectConfirmation{{Method: holderOfKeyMethod}} }, false},
		{"SenderVouches", func() []saml.SubjectConfirmation {
			return []saml.SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"}}
		}, false},
		{"OtherRecipient", data(saml.SubjectConfirmationData{Recipient: "https://other.example.com/acs"}), false},
		{"OtherAddress", data(saml.SubjectConfirmationData{Address: "192.0.2.99"}), false},
		{"OtherRequest", data(saml.SubjectConfirmationData{InResponseTo: "id-other"}), false},
		{"EarlierNotOnOrAfter", at(time.Second, notOnOrAfter), false},
		{"NotBefore", at(0, notBefore), false},
		{"ConfirmationNameID", func() []saml.SubjectConfirmation {
			return []saml.SubjectConfirmation{{Method: samlcore.BearerSubjectConfirmationMethod, NameID: &saml.NameID{Value: "alice"}}}
		}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			w := serveSSOWithSubject(t, test, subjectSession(),
				&saml.Subject{NameID: &saml.NameID{Value: "alice"}, SubjectConfirmations: tc.have()})

			response := subjectResponse(t, w)
			if tc.expected {
				assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
			} else {
				assertAuthnFailed(t, response)
			}
		})
	}
}

func TestServeSSOMatchesConfirmationOfCustomAssertion(t *testing.T) {
	testCases := []struct {
		name string
		have []saml.SubjectConfirmation
	}{
		{name: "Bearer", have: bearer()},
		{name: "HolderOfKey", have: []saml.SubjectConfirmation{{Method: holderOfKeyMethod}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().AssertionMaker = assertionMakerFunc(func(req *AuthnRequest, session *saml.Session) error {
				if err := (DefaultAssertionMaker{}).MakeAssertion(samlcore.RequestContext(req.HTTPRequest), req, session); err != nil {
					return err
				}

				req.Assertion.Subject.SubjectConfirmations = []saml.SubjectConfirmation{{Method: holderOfKeyMethod}}

				return nil
			})
			subject := &saml.Subject{NameID: &saml.NameID{Value: "alice"}, SubjectConfirmations: tc.have}
			w := serveSSOWithSubject(t, test, subjectSession(), subject)
			assertAuthnFailed(t, subjectResponse(t, w))
		})
	}
}

func TestSatisfiesConfirmationDataPeriod(t *testing.T) {
	now := testNow()
	testCases := []struct {
		name          string
		haveRequested saml.SubjectConfirmationData
		haveAsserted  *saml.SubjectConfirmationData
		expected      bool
	}{
		{"NoAssertedData", saml.SubjectConfirmationData{Recipient: "r"}, nil, false},
		{"SameNotBefore", saml.SubjectConfirmationData{NotBefore: saml.RelaxedTime{Time: now}}, &saml.SubjectConfirmationData{NotBefore: saml.RelaxedTime{Time: now}}, true},
		{"LaterNotBefore", saml.SubjectConfirmationData{NotBefore: saml.RelaxedTime{Time: now}}, &saml.SubjectConfirmationData{NotBefore: saml.RelaxedTime{Time: now.Add(time.Second)}}, true},
		{"EarlierNotBefore", saml.SubjectConfirmationData{NotBefore: saml.RelaxedTime{Time: now}}, &saml.SubjectConfirmationData{NotBefore: saml.RelaxedTime{Time: now.Add(-time.Second)}}, false},
		{"NoAssertedNotBefore", saml.SubjectConfirmationData{NotBefore: saml.RelaxedTime{Time: now}}, &saml.SubjectConfirmationData{}, false},
		{"SameNotOnOrAfter", saml.SubjectConfirmationData{NotOnOrAfter: saml.RelaxedTime{Time: now}}, &saml.SubjectConfirmationData{NotOnOrAfter: saml.RelaxedTime{Time: now}}, true},
		{"NoAssertedNotOnOrAfter", saml.SubjectConfirmationData{NotOnOrAfter: saml.RelaxedTime{Time: now}}, &saml.SubjectConfirmationData{}, false},
		{"SameAddress", saml.SubjectConfirmationData{Address: "192.0.2.1"}, &saml.SubjectConfirmationData{Address: "192.0.2.1"}, true},
		{"AddressInOtherNotation", saml.SubjectConfirmationData{Address: "2001:DB8:0::1"}, &saml.SubjectConfirmationData{Address: "2001:db8::1"}, true},
		{"ShouldMatchMappedIPv4Address", saml.SubjectConfirmationData{Address: "::ffff:192.0.2.1"}, &saml.SubjectConfirmationData{Address: "192.0.2.1"}, true},
		{"OtherAddress", saml.SubjectConfirmationData{Address: "2001:db8::1"}, &saml.SubjectConfirmationData{Address: "2001:db8::2"}, false},
		{"InvalidRequestedAddress", saml.SubjectConfirmationData{Address: "192.0.2.1:443"}, &saml.SubjectConfirmationData{Address: "192.0.2.1"}, false},
		{"NoAssertedAddress", saml.SubjectConfirmationData{Address: "192.0.2.1"}, &saml.SubjectConfirmationData{}, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			requested := tc.haveRequested
			assert.Equal(t, satisfiesConfirmationData(&requested, tc.haveAsserted), tc.expected)
		})
	}
}

func TestServeSSOUsesConfiguredSubjectEnforcer(t *testing.T) {
	t.Run("AcceptsWhatTheDefaultWouldNot", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().SubjectEnforcer = subjectEnforcerFunc(func(*AuthnRequest, *saml.Session) error { return nil })
		w := serveSSOWithSubject(t, test, subjectSession(),
			&saml.Subject{NameID: &saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "alice@example.com"}})
		assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, saml.StatusSuccess)
	})

	t.Run("Refuses", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		var seen *saml.Session

		test.Config().SubjectEnforcer = subjectEnforcerFunc(func(_ *AuthnRequest, session *saml.Session) error {
			seen = session
			return errors.New("not the same principal")
		})
		session := subjectSession()
		w := serveSSOWithSubject(t, test, session, &saml.Subject{NameID: &saml.NameID{Value: "alice"}})
		response := subjectResponse(t, w)
		assertAuthnFailed(t, response)
		assert.True(t, statusSaysNothingOfTheRequest(response.Status))
		assert.True(t, seen == session)
	})

	t.Run("NotUsedWithoutASubject", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().SubjectEnforcer = subjectEnforcerFunc(func(*AuthnRequest, *saml.Session) error {
			return errors.New("called")
		})
		w := serveSSOWithSubject(t, test, subjectSession(), nil)
		assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, saml.StatusSuccess)
	})
}

func TestServeSSORejectsEmptySubject(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	w := serveSSOWithSubject(t, test, &saml.Session{ID: "s"}, &saml.Subject{NameID: &saml.NameID{}})
	assert.Equal(t, w.Code, http.StatusOK)

	response := subjectResponse(t, w)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}

func TestServeSSOSubjectFormatIsFirstCandidate(t *testing.T) {
	email := string(saml.EmailAddressNameIDFormat)
	session := &saml.Session{ID: "s", NameID: "alice@example.com", NameIDFormat: email}

	testCases := []struct {
		name string
		have *saml.Subject
	}{
		{name: "Email", have: &saml.Subject{NameID: &saml.NameID{Format: email, Value: "alice@example.com"}}},
		{name: "EmailWithQualifier", have: &saml.Subject{NameID: &saml.NameID{Format: email, NameQualifier: "https://idp.example.com/saml/metadata", Value: "alice@example.com"}}},
		{name: "EmailWithConfirmation", have: &saml.Subject{NameID: &saml.NameID{Format: email, Value: "alice@example.com"}, SubjectConfirmations: bearer()}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			withSPNameIDFormats(test, saml.TransientNameIDFormat)
			captured := captureNameID(test)

			w := serveSSOWithSubject(t, test, session, tc.have)
			assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, saml.StatusSuccess)
			require.NotNil(t, *captured)
			assert.Equal(t, (*captured).Format, email)
			assert.Equal(t, (*captured).Value, "alice@example.com")
		})
	}

	t.Run("FormatTheProviderCantIssue", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		withSPNameIDFormats(test, saml.TransientNameIDFormat)
		w := serveSSOWithSubject(t, test, session, &saml.Subject{NameID: &saml.NameID{Format: "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName", Value: "alice@example.com"}})
		assertAuthnFailed(t, subjectResponse(t, w))
	})
}

type subjectEnforcerFunc func(*AuthnRequest, *saml.Session) error

func (f subjectEnforcerFunc) EnforceSubject(_ context.Context, req *AuthnRequest, session *saml.Session) error {
	return f(req, session)
}

func serveSSOWithSubject(t *testing.T, test *IdentityProviderTest, session *saml.Session, subject *saml.Subject) *httptest.ResponseRecorder {
	t.Helper()

	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session { return session },
	}

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
	require.NoError(t, err)

	request.NameIDPolicy = nil
	request.Subject = subject
	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	test.IDP.ServeSSO(w, r)

	return w
}

func subjectSession() *saml.Session {
	return &saml.Session{ID: "s", NameID: "alice", NameIDFormat: string(saml.EmailAddressNameIDFormat)}
}

func subjectResponse(t *testing.T, w *httptest.ResponseRecorder) saml.Response {
	t.Helper()
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	_, response := postedResponse(t, w.Body.String())

	return response
}

func assertAuthnFailed(t *testing.T, response saml.Response) {
	t.Helper()
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusAuthnFailed)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}

type assertionMakerFunc func(*AuthnRequest, *saml.Session) error

func (f assertionMakerFunc) MakeAssertion(_ context.Context, req *AuthnRequest, session *saml.Session) error {
	return f(req, session)
}

func bearer() []saml.SubjectConfirmation {
	return []saml.SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer"}}
}
