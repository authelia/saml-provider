// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlidp"
)

func TestServeSSOEncryptedSubjectOfOtherPrincipal(t *testing.T) {
	for _, binding := range encryptedSubjectBindings {
		t.Run(binding.name, func(t *testing.T) {
			f := newEncryptedSubjectFixture(t)

			bob := f.alice()
			bob.Value = "bob"

			w := binding.serve(f, t, f.requestElement(t, binding.name, f.encrypted(t, bob)), true)
			assertAuthnFailed(t, subjectResponse(t, w))
			assert.Len(t, f.unidentified(), 0)
		})
	}
}

func TestServeSSOUnsignedEncryptedSubjectIsUnsupported(t *testing.T) {
	for _, binding := range encryptedSubjectBindings {
		testCases := []struct {
			name string
			have func(*testing.T, *IdentityProviderTest) *samlcore.ElementEncrypter
		}{
			{name: "Valid", have: idpEncrypter},
			{name: "AnotherKey", have: otherKeyEncrypter},
		}

		for _, tc := range testCases {
			t.Run(binding.name+"/"+tc.name, func(t *testing.T) {
				f := newEncryptedSubjectFixture(t)
				f.allowUnsigned()

				encryptedID, err := tc.have(t, f.test).EncryptNameID(f.alice())
				require.NoError(t, err)

				w := binding.serve(f, t, f.requestElement(t, binding.name, encryptedID), false)
				assertSubjectStatus(t, w, saml.StatusRequester, saml.StatusRequestUnsupported)

				assert.Len(t, f.requests, 0)
				assert.Len(t, f.unidentified(), 0)
			})
		}
	}
}

func TestServeSSOEncryptedSubjectWithoutEncryptionKey(t *testing.T) {
	for _, binding := range encryptedSubjectBindings {
		t.Run(binding.name, func(t *testing.T) {
			f := newEncryptedSubjectFixture(t)
			f.metadata = withoutEncryptionKey(nil)

			encryptedID, err := otherKeyEncrypter(t, f.test).EncryptNameID(f.alice())
			require.NoError(t, err)

			for _, identifier := range []*etree.Element{f.encrypted(t, f.alice()), encryptedID} {
				w := binding.serve(f, t, f.requestElement(t, binding.name, identifier), true)
				assertSubjectStatus(t, w, saml.StatusRequester, saml.StatusRequestUnsupported)
			}

			assert.Len(t, f.requests, 0)
			assert.Len(t, f.unidentified(), 0)
		})
	}
}

func TestServeSSOUnidentifiedEncryptedSubject(t *testing.T) {
	const other = "https://other.example.com/metadata"

	testCases := []struct {
		name     string
		have     func(*encryptedSubjectFixture, *testing.T) *etree.Element
		expected string
	}{
		{
			name: "EncryptedToAnotherKey",
			have: func(f *encryptedSubjectFixture, t *testing.T) *etree.Element {
				encryptedID, err := otherKeyEncrypter(t, f.test).EncryptNameID(f.alice())
				require.NoError(t, err)

				return encryptedID
			},
			expected: "cannot decrypt the EncryptedID",
		},
		{
			name: "SPNameQualifierOfAnotherServiceProvider",
			have: func(f *encryptedSubjectFixture, t *testing.T) *etree.Element {
				nameID := f.alice()
				nameID.SPNameQualifier = other

				return f.encrypted(t, nameID)
			},
			expected: "SPNameQualifier of another service provider",
		},
		{
			name: "NameQualifierOfAnotherIdentityProvider",
			have: func(f *encryptedSubjectFixture, t *testing.T) *etree.Element {
				return f.encrypted(t, &saml.NameID{Format: string(saml.PersistentNameIDFormat), NameQualifier: other, Value: "alice"})
			},
			expected: "NameQualifier of another identity provider",
		},
		{
			name: "EncryptedFormat",
			have: func(f *encryptedSubjectFixture, t *testing.T) *etree.Element {
				return f.encrypted(t, &saml.NameID{Format: string(saml.EncryptedNameIDFormat), Value: "alice"})
			},
			expected: "encrypted format",
		},
	}

	for _, binding := range encryptedSubjectBindings {
		baseline := newEncryptedSubjectFixture(t)
		mismatch := subjectResponse(t, binding.serve(baseline, t,
			baseline.requestElement(t, binding.name, (&saml.NameID{Value: "bob"}).Element()), true))
		assertAuthnFailed(t, mismatch)
		require.Len(t, baseline.requests, 1)

		for _, tc := range testCases {
			t.Run(binding.name+"/"+tc.name, func(t *testing.T) {
				f := newEncryptedSubjectFixture(t)

				enforced := 0
				f.test.Config().SubjectEnforcer = subjectEnforcerFunc(func(*samlidp.AuthnRequest, *saml.Session) error {
					enforced++

					return nil
				})

				w := binding.serve(f, t, f.requestElement(t, binding.name, tc.have(f, t)), true)

				response := subjectResponse(t, w)
				assertAuthnFailed(t, response)
				assert.Equal(t, response.Status, mismatch.Status)
				assert.True(t, statusSaysNothingOfTheRequest(response.Status))
				assert.Equal(t, enforced, 0)

				require.Len(t, f.requests, 1)
				assert.True(t, f.requests[0].SubjectEncrypted)
				assert.Nil(t, f.requests[0].Request.Subject.NameID)

				reasons := f.unidentified()
				require.Len(t, reasons, 1)
				assert.Contains(t, reasons[0], tc.expected)

				var log strings.Builder

				for _, event := range f.test.Events.Events() {
					log.WriteString(event.String() + "\n")
				}

				assert.Contains(t, log.String(), string(saml.EventPrincipalUnidentified))
			})
		}
	}
}

func TestServeSSOSubjectIdentifierRules(t *testing.T) {
	baseID := func() *etree.Element {
		el := etree.NewElement("saml:BaseID")
		el.CreateAttr("NameQualifier", "https://idp.example.com/saml/metadata")

		return el
	}

	for _, binding := range encryptedSubjectBindings {
		for _, signed := range []bool{false, true} {
			name := binding.name + "/unsigned"
			if signed {
				name = binding.name + "/signed"
			}

			t.Run(name, func(t *testing.T) {
				f := newEncryptedSubjectFixture(t)
				if !signed {
					f.allowUnsigned()
				}

				testCases := []struct {
					name     string
					have     []*etree.Element
					expected string
				}{
					{"EncryptedIDBesideNameID", []*etree.Element{f.alice().Element(), f.encrypted(t, f.alice())}, saml.StatusRequestDenied},
					{"TwoEncryptedIDs", []*etree.Element{f.encrypted(t, f.alice()), f.encrypted(t, f.alice())}, saml.StatusRequestDenied},
					{"TwoNameIDs", []*etree.Element{f.alice().Element(), f.alice().Element()}, saml.StatusRequestDenied},
					{"BaseIDBesideNameID", []*etree.Element{baseID(), f.alice().Element()}, saml.StatusRequestDenied},
					{"BaseID", []*etree.Element{baseID()}, saml.StatusRequestUnsupported},
				}

				for _, tc := range testCases {
					t.Run(tc.name, func(t *testing.T) {
						w := binding.serve(f, t, f.requestElement(t, binding.name, tc.have...), signed)
						assertSubjectStatus(t, w, saml.StatusRequester, tc.expected)
					})
				}

				assert.Len(t, f.requests, 0)
				assert.Len(t, f.unidentified(), 0)
			})
		}
	}
}

func TestServeSSOEncryptedSubjectMustBeSigned(t *testing.T) {
	f := newEncryptedSubjectFixture(t)

	signingContext, err := GetSigningContext(context.Background(), &f.test.SP)
	require.NoError(t, err)

	signed, err := signingContext.SignEnveloped(f.requestElement(t, saml.HTTPPostBinding, f.alice().Element()))
	require.NoError(t, err)

	subject := signed.FindElement("./Subject")
	subject.RemoveChild(subject.FindElement("./NameID"))
	subject.AddChild(f.encrypted(t, f.alice()))

	doc := etree.NewDocument()
	doc.SetRoot(signed)

	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	f.test.IDP.ServeSSO(w, r)

	assert.Equal(t, w.Code, http.StatusBadRequest, "the signature doesn't verify")
	assert.Len(t, f.requests, 0)
	assert.Len(t, f.unidentified(), 0)
}

type encryptedSubjectFixture struct {
	test *IdentityProviderTest

	requests []*samlidp.AuthnRequest

	metadata func(*saml.EntityDescriptor)
}

func newEncryptedSubjectFixture(t *testing.T) *encryptedSubjectFixture {
	t.Helper()

	f := &encryptedSubjectFixture{test: signatureTestIDP(t)}

	f.test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, req *samlidp.AuthnRequest) *saml.Session {
			f.requests = append(f.requests, req)

			return subjectSession()
		},
	}
	f.test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID != spConfig(&f.test.SP).MetadataURL.String() {
				return nil, os.ErrNotExist
			}

			metadata := f.test.SP.Metadata(context.Background())
			if f.metadata != nil {
				f.metadata(metadata)
			}

			return metadata, nil
		},
	}

	return f
}

func (f *encryptedSubjectFixture) alice() *saml.NameID {
	return &saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "alice"}
}

func (f *encryptedSubjectFixture) requestElement(t *testing.T, binding string, identifiers ...*etree.Element) *etree.Element {
	t.Helper()

	unsigned := *cloneSP(&f.test.SP)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true

	request, err := unsigned.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, binding, saml.HTTPPostBinding)
	require.NoError(t, err)

	request.NameIDPolicy = nil
	request.Subject = &saml.Subject{}

	el := request.Element()

	subject := el.FindElement("./Subject")
	require.NotNil(t, subject)

	for _, identifier := range identifiers {
		subject.AddChild(identifier)
	}

	return el
}

func (f *encryptedSubjectFixture) encrypted(t *testing.T, nameID *saml.NameID) *etree.Element {
	t.Helper()

	encryptedID, err := idpEncrypter(t, f.test).EncryptNameID(nameID)
	require.NoError(t, err)

	return encryptedID
}

func (f *encryptedSubjectFixture) allowUnsigned() {
	edit := f.metadata

	f.metadata = func(metadata *saml.EntityDescriptor) {
		if edit != nil {
			edit(metadata)
		}

		metadata.SPSSODescriptors[0].AuthnRequestsSigned = nil
	}
}

func (f *encryptedSubjectFixture) post(t *testing.T, el *etree.Element, signed bool) *httptest.ResponseRecorder {
	t.Helper()

	if signed {
		signingContext, err := GetSigningContext(context.Background(), &f.test.SP)
		require.NoError(t, err)

		el, err = signingContext.SignEnveloped(el)
		require.NoError(t, err)
	}

	doc := etree.NewDocument()
	doc.SetRoot(el)

	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}}
	r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	f.test.IDP.ServeSSO(w, r)

	return w
}

func (f *encryptedSubjectFixture) redirect(t *testing.T, el *etree.Element, signed bool) *httptest.ResponseRecorder {
	t.Helper()

	sp := *cloneSP(&f.test.SP)
	if !signed {
		spConfig(&sp).SignatureMethod = ""
		spConfig(&sp).SendUnsignedAuthnRequests = true
	}

	u, err := redirectURL(context.Background(), signatureTestSSOURL, el, "relay", &sp)
	require.NoError(t, err)
	assert.Equal(t, u.Query().Has("Signature"), signed)

	w := httptest.NewRecorder()
	f.test.IDP.ServeSSO(w, httptest.NewRequest(http.MethodGet, u.String(), nil))

	return w
}

func (f *encryptedSubjectFixture) unidentified() []string {
	events := eventsOfKind(f.test.Events, saml.EventPrincipalUnidentified)
	reasons := make([]string, 0, len(events))

	for _, event := range events {
		reasons = append(reasons, event.Err.Debug())
	}

	return reasons
}

func assertSubjectStatus(t *testing.T, w *httptest.ResponseRecorder, top, second string) {
	t.Helper()

	response := subjectResponse(t, w)
	assert.Equal(t, response.Status.StatusCode.Value, top)
	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, second)
	assert.Nil(t, response.Assertion)
	assert.Nil(t, response.EncryptedAssertion)
}
