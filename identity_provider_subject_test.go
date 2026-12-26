// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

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
)

func TestServeSSOAcceptsMatchingSubject(t *testing.T) {
	email := string(EmailAddressNameIDFormat)
	for name, subject := range map[string]*Subject{
		"value":                  {NameID: &NameID{Value: "alice"}},
		"format":                 {NameID: &NameID{Format: email, Value: "alice"}},
		"unspecified format":     {NameID: &NameID{Format: string(UnspecifiedNameIDFormat), Value: "alice"}},
		"unspecified format 2.0": {NameID: &NameID{Format: unspecifiedNameIDFormat20, Value: "alice"}},
		"qualifiers": {NameID: &NameID{
			NameQualifier:   "https://idp.example.com/saml/metadata",
			SPNameQualifier: "https://sp.example.com/saml2/metadata",
			Value:           "alice",
		}},
		"bearer confirmation": {NameID: &NameID{Value: "alice"}, SubjectConfirmations: bearer()},
		"one of the confirmations": {NameID: &NameID{Value: "alice"}, SubjectConfirmations: append(
			[]SubjectConfirmation{{Method: holderOfKeyMethod}}, bearer()...)},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			w := serveSSOWithSubject(t, test, subjectSession(), subject)
			assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, StatusSuccess)
		})
	}
}

func TestServeSSORejectsOtherSubject(t *testing.T) {
	for name, subject := range map[string]*Subject{
		"other value":          {NameID: &NameID{Value: "bob"}},
		"other format":         {NameID: &NameID{Format: string(PersistentNameIDFormat), Value: "alice"}},
		"other name qualifier": {NameID: &NameID{NameQualifier: "https://other.example.com", Value: "alice"}},
		"other sp qualifier":   {NameID: &NameID{SPNameQualifier: "https://other.example.com", Value: "alice"}},
		"sp provided id":       {NameID: &NameID{SPProvidedID: "a1", Value: "alice"}},
		"no identifier":        {SubjectConfirmations: bearer()},
		"empty value":          {NameID: &NameID{}},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			w := serveSSOWithSubject(t, test, subjectSession(), subject)
			assertAuthnFailed(t, subjectResponse(t, w))
		})
	}
}

func TestServeSSOMatchesSubjectConfirmation(t *testing.T) {
	data := func(d SubjectConfirmationData) func() []SubjectConfirmation {
		return func() []SubjectConfirmation {
			return []SubjectConfirmation{{Method: bearerSubjectConfirmationMethod, SubjectConfirmationData: &d}}
		}
	}
	at := func(offset time.Duration, set func(*SubjectConfirmationData, time.Time)) func() []SubjectConfirmation {
		return func() []SubjectConfirmation {
			var d SubjectConfirmationData
			set(&d, testNow().Add(offset))

			return data(d)()
		}
	}
	notOnOrAfter := func(d *SubjectConfirmationData, t time.Time) { d.NotOnOrAfter = RelaxedTime{Time: t} }

	notBefore := func(d *SubjectConfirmationData, t time.Time) { d.NotBefore = RelaxedTime{Time: t} }
	for name, tc := range map[string]struct {
		confirmations func() []SubjectConfirmation
		success       bool
	}{
		"recipient":             {data(SubjectConfirmationData{Recipient: "https://sp.example.com/saml2/acs"}), true},
		"later not on or after": {at(time.Hour, notOnOrAfter), true},
		"holder of key":         {func() []SubjectConfirmation { return []SubjectConfirmation{{Method: holderOfKeyMethod}} }, false},
		"sender vouches": {func() []SubjectConfirmation {
			return []SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"}}
		}, false},
		"other recipient":         {data(SubjectConfirmationData{Recipient: "https://other.example.com/acs"}), false},
		"other address":           {data(SubjectConfirmationData{Address: "192.0.2.99"}), false},
		"other request":           {data(SubjectConfirmationData{InResponseTo: "id-other"}), false},
		"earlier not on or after": {at(time.Second, notOnOrAfter), false},
		"not before":              {at(0, notBefore), false},
		"confirmation name id": {func() []SubjectConfirmation {
			return []SubjectConfirmation{{Method: bearerSubjectConfirmationMethod, NameID: &NameID{Value: "alice"}}}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			w := serveSSOWithSubject(t, test, subjectSession(),
				&Subject{NameID: &NameID{Value: "alice"}, SubjectConfirmations: tc.confirmations()})

			response := subjectResponse(t, w)
			if tc.success {
				assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
			} else {
				assertAuthnFailed(t, response)
			}
		})
	}
}

func TestServeSSOMatchesConfirmationOfCustomAssertion(t *testing.T) {
	for name, requested := range map[string][]SubjectConfirmation{
		"bearer":        bearer(),
		"holder of key": {{Method: holderOfKeyMethod}},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().AssertionMaker = assertionMakerFunc(func(req *IdpAuthnRequest, session *Session) error {
				if err := (DefaultAssertionMaker{}).MakeAssertion(requestContext(req.HTTPRequest), req, session); err != nil {
					return err
				}

				req.Assertion.Subject.SubjectConfirmations = []SubjectConfirmation{{Method: holderOfKeyMethod}}

				return nil
			})
			subject := &Subject{NameID: &NameID{Value: "alice"}, SubjectConfirmations: requested}
			w := serveSSOWithSubject(t, test, subjectSession(), subject)
			assertAuthnFailed(t, subjectResponse(t, w))
		})
	}
}

func TestSatisfiesConfirmationDataPeriod(t *testing.T) {
	now := testNow()
	for name, tc := range map[string]struct {
		requested SubjectConfirmationData
		asserted  *SubjectConfirmationData
		satisfied bool
	}{
		"no asserted data":             {SubjectConfirmationData{Recipient: "r"}, nil, false},
		"same not before":              {SubjectConfirmationData{NotBefore: RelaxedTime{Time: now}}, &SubjectConfirmationData{NotBefore: RelaxedTime{Time: now}}, true},
		"later not before":             {SubjectConfirmationData{NotBefore: RelaxedTime{Time: now}}, &SubjectConfirmationData{NotBefore: RelaxedTime{Time: now.Add(time.Second)}}, true},
		"earlier not before":           {SubjectConfirmationData{NotBefore: RelaxedTime{Time: now}}, &SubjectConfirmationData{NotBefore: RelaxedTime{Time: now.Add(-time.Second)}}, false},
		"no asserted not before":       {SubjectConfirmationData{NotBefore: RelaxedTime{Time: now}}, &SubjectConfirmationData{}, false},
		"same not on or after":         {SubjectConfirmationData{NotOnOrAfter: RelaxedTime{Time: now}}, &SubjectConfirmationData{NotOnOrAfter: RelaxedTime{Time: now}}, true},
		"no asserted not on or after":  {SubjectConfirmationData{NotOnOrAfter: RelaxedTime{Time: now}}, &SubjectConfirmationData{}, false},
		"same address":                 {SubjectConfirmationData{Address: "192.0.2.1"}, &SubjectConfirmationData{Address: "192.0.2.1"}, true},
		"address in other notation":    {SubjectConfirmationData{Address: "2001:DB8:0::1"}, &SubjectConfirmationData{Address: "2001:db8::1"}, true},
		"ShouldMatchMappedIPv4Address": {SubjectConfirmationData{Address: "::ffff:192.0.2.1"}, &SubjectConfirmationData{Address: "192.0.2.1"}, true},
		"other address":                {SubjectConfirmationData{Address: "2001:db8::1"}, &SubjectConfirmationData{Address: "2001:db8::2"}, false},
		"invalid requested address":    {SubjectConfirmationData{Address: "192.0.2.1:443"}, &SubjectConfirmationData{Address: "192.0.2.1"}, false},
		"no asserted address":          {SubjectConfirmationData{Address: "192.0.2.1"}, &SubjectConfirmationData{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			requested := tc.requested
			assert.Equal(t, satisfiesConfirmationData(&requested, tc.asserted), tc.satisfied)
		})
	}
}

func TestServeSSOUsesConfiguredSubjectEnforcer(t *testing.T) {
	t.Run("accepts what the default would not", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().SubjectEnforcer = subjectEnforcerFunc(func(*IdpAuthnRequest, *Session) error { return nil })
		w := serveSSOWithSubject(t, test, subjectSession(),
			&Subject{NameID: &NameID{Format: string(EmailAddressNameIDFormat), Value: "alice@example.com"}})
		assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, StatusSuccess)
	})

	t.Run("refuses", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)

		var seen *Session

		test.Config().SubjectEnforcer = subjectEnforcerFunc(func(_ *IdpAuthnRequest, session *Session) error {
			seen = session
			return errors.New("not the same principal")
		})
		session := subjectSession()
		w := serveSSOWithSubject(t, test, session, &Subject{NameID: &NameID{Value: "alice"}})
		response := subjectResponse(t, w)
		assertAuthnFailed(t, response)
		assert.True(t, statusSaysNothingOfTheRequest(response.Status))
		assert.True(t, seen == session)
	})

	t.Run("not used without a subject", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		test.Config().SubjectEnforcer = subjectEnforcerFunc(func(*IdpAuthnRequest, *Session) error {
			return errors.New("called")
		})
		w := serveSSOWithSubject(t, test, subjectSession(), nil)
		assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, StatusSuccess)
	})
}

func TestServeSSORejectsEmptySubject(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	w := serveSSOWithSubject(t, test, &Session{ID: "s"}, &Subject{NameID: &NameID{}})
	assert.Equal(t, w.Code, http.StatusOK)

	response := subjectResponse(t, w)
	assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}

func TestServeSSOSubjectFormatIsFirstCandidate(t *testing.T) {
	email := string(EmailAddressNameIDFormat)
	session := &Session{ID: "s", NameID: "alice@example.com", NameIDFormat: email}

	for name, subject := range map[string]*Subject{
		"email":                   {NameID: &NameID{Format: email, Value: "alice@example.com"}},
		"email with qualifier":    {NameID: &NameID{Format: email, NameQualifier: "https://idp.example.com/saml/metadata", Value: "alice@example.com"}},
		"email with confirmation": {NameID: &NameID{Format: email, Value: "alice@example.com"}, SubjectConfirmations: bearer()},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			withSPNameIDFormats(test, TransientNameIDFormat)
			captured := captureNameID(test)

			w := serveSSOWithSubject(t, test, session, subject)
			assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, StatusSuccess)
			require.NotNil(t, *captured)
			assert.Equal(t, (*captured).Format, email)
			assert.Equal(t, (*captured).Value, "alice@example.com")
		})
	}

	t.Run("format the provider can't issue", func(t *testing.T) {
		test := NewIdentityProviderTest(t, applyKey)
		withSPNameIDFormats(test, TransientNameIDFormat)
		w := serveSSOWithSubject(t, test, session, &Subject{NameID: &NameID{Format: "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName", Value: "alice@example.com"}})
		assertAuthnFailed(t, subjectResponse(t, w))
	})
}

type subjectEnforcerFunc func(*IdpAuthnRequest, *Session) error

func (f subjectEnforcerFunc) EnforceSubject(_ context.Context, req *IdpAuthnRequest, session *Session) error {
	return f(req, session)
}

func serveSSOWithSubject(t *testing.T, test *IdentityProviderTest, session *Session, subject *Subject) *httptest.ResponseRecorder {
	t.Helper()

	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session { return session },
	}

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", HTTPPostBinding, HTTPPostBinding)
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

func subjectSession() *Session {
	return &Session{ID: "s", NameID: "alice", NameIDFormat: string(EmailAddressNameIDFormat)}
}

func subjectResponse(t *testing.T, w *httptest.ResponseRecorder) Response {
	t.Helper()
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	_, response := postedResponse(t, w.Body.String())

	return response
}

func assertAuthnFailed(t *testing.T, response Response) {
	t.Helper()
	assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, StatusAuthnFailed)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}

type assertionMakerFunc func(*IdpAuthnRequest, *Session) error

func (f assertionMakerFunc) MakeAssertion(_ context.Context, req *IdpAuthnRequest, session *Session) error {
	return f(req, session)
}

func bearer() []SubjectConfirmation {
	return []SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer"}}
}
