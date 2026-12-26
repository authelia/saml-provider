// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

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

	"authelia.com/provider/saml/internal/dsig"
)

func TestServeSSOEncryptedSubject(t *testing.T) {
	for _, binding := range encryptedSubjectBindings {
		t.Run(binding.name, func(t *testing.T) {
			f := newEncryptedSubjectFixture(t)

			el := f.requestElement(t, binding.name, f.encrypted(t, f.alice()))
			assert.False(t, strings.Contains(elementToString(el), "alice"))

			var enforced []NameID

			f.test.Config().SubjectEnforcer = subjectEnforcerFunc(func(req *IdpAuthnRequest, session *Session) error {
				enforced = append(enforced, *req.Request.Subject.NameID)

				return DefaultSubjectEnforcer{}.EnforceSubject(requestContext(req.HTTPRequest), req, session)
			})

			w := binding.serve(f, t, el, true)
			assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, StatusSuccess)

			require.Len(t, f.requests, 1)

			req := f.requests[0]
			assert.True(t, req.SubjectEncrypted)
			require.NotNil(t, req.Request.Subject.NameID)
			assert.Equal(t, *req.Request.Subject.NameID, *f.alice())
			assert.Equal(t, enforced, []NameID{*f.alice()})

			assertEncryptedIDIssued(t, f.test, req)
			assert.Len(t, f.unidentified(), 0)
		})
	}
}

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

func TestServeSSOPlainSubjectIsNotEncrypted(t *testing.T) {
	f := newEncryptedSubjectFixture(t)

	w := f.post(t, f.requestElement(t, HTTPPostBinding, f.alice().Element()), true)
	assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, StatusSuccess)

	require.Len(t, f.requests, 1)
	assert.False(t, f.requests[0].SubjectEncrypted)

	assertionEl := sentAssertionEl(t, f.test, f.requests[0])
	assert.NotNil(t, assertionEl.FindElement("./Subject/NameID"))
	assert.Nil(t, assertionEl.FindElement("./Subject/EncryptedID"))
}

func TestServeSSOUnsignedEncryptedSubjectIsUnsupported(t *testing.T) {
	for _, binding := range encryptedSubjectBindings {
		for name, encrypter := range map[string]func(*testing.T, *IdentityProviderTest) *elementEncrypter{
			"valid":       idpEncrypter,
			"another key": otherKeyEncrypter,
		} {
			t.Run(binding.name+"/"+name, func(t *testing.T) {
				f := newEncryptedSubjectFixture(t)
				f.allowUnsigned()

				encryptedID, err := encrypter(t, f.test).encryptNameID(f.alice())
				require.NoError(t, err)

				w := binding.serve(f, t, f.requestElement(t, binding.name, encryptedID), false)
				assertSubjectStatus(t, w, StatusRequester, StatusRequestUnsupported)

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

			encryptedID, err := otherKeyEncrypter(t, f.test).encryptNameID(f.alice())
			require.NoError(t, err)

			for _, identifier := range []*etree.Element{f.encrypted(t, f.alice()), encryptedID} {
				w := binding.serve(f, t, f.requestElement(t, binding.name, identifier), true)
				assertSubjectStatus(t, w, StatusRequester, StatusRequestUnsupported)
			}

			assert.Len(t, f.requests, 0)
			assert.Len(t, f.unidentified(), 0)
		})
	}
}

func TestServeSSOUnidentifiedEncryptedSubject(t *testing.T) {
	const other = "https://other.example.com/metadata"

	cases := []struct {
		name    string
		encrypt func(*encryptedSubjectFixture, *testing.T) *etree.Element
		reason  string
	}{
		{
			name: "encrypted to another key",
			encrypt: func(f *encryptedSubjectFixture, t *testing.T) *etree.Element {
				encryptedID, err := otherKeyEncrypter(t, f.test).encryptNameID(f.alice())
				require.NoError(t, err)

				return encryptedID
			},
			reason: "cannot decrypt the EncryptedID",
		},
		{
			name: "SPNameQualifier of another service provider",
			encrypt: func(f *encryptedSubjectFixture, t *testing.T) *etree.Element {
				nameID := f.alice()
				nameID.SPNameQualifier = other

				return f.encrypted(t, nameID)
			},
			reason: "SPNameQualifier of another service provider",
		},
		{
			name: "NameQualifier of another identity provider",
			encrypt: func(f *encryptedSubjectFixture, t *testing.T) *etree.Element {
				return f.encrypted(t, &NameID{Format: string(PersistentNameIDFormat), NameQualifier: other, Value: "alice"})
			},
			reason: "NameQualifier of another identity provider",
		},
		{
			name: "encrypted format",
			encrypt: func(f *encryptedSubjectFixture, t *testing.T) *etree.Element {
				return f.encrypted(t, &NameID{Format: string(EncryptedNameIDFormat), Value: "alice"})
			},
			reason: "encrypted format",
		},
	}

	for _, binding := range encryptedSubjectBindings {
		baseline := newEncryptedSubjectFixture(t)
		mismatch := subjectResponse(t, binding.serve(baseline, t,
			baseline.requestElement(t, binding.name, (&NameID{Value: "bob"}).Element()), true))
		assertAuthnFailed(t, mismatch)
		require.Len(t, baseline.requests, 1)

		for _, tc := range cases {
			t.Run(binding.name+"/"+tc.name, func(t *testing.T) {
				f := newEncryptedSubjectFixture(t)

				enforced := 0
				f.test.Config().SubjectEnforcer = subjectEnforcerFunc(func(*IdpAuthnRequest, *Session) error {
					enforced++

					return nil
				})

				w := binding.serve(f, t, f.requestElement(t, binding.name, tc.encrypt(f, t)), true)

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
				assert.Contains(t, reasons[0], tc.reason)

				var log strings.Builder

				for _, event := range f.test.Events.Events() {
					log.WriteString(event.String() + "\n")
				}

				assert.Contains(t, log.String(), string(EventPrincipalUnidentified))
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

				for _, tc := range []struct {
					name        string
					identifiers []*etree.Element
					second      string
				}{
					{"EncryptedID beside NameID", []*etree.Element{f.alice().Element(), f.encrypted(t, f.alice())}, StatusRequestDenied},
					{"two EncryptedIDs", []*etree.Element{f.encrypted(t, f.alice()), f.encrypted(t, f.alice())}, StatusRequestDenied},
					{"two NameIDs", []*etree.Element{f.alice().Element(), f.alice().Element()}, StatusRequestDenied},
					{"BaseID beside NameID", []*etree.Element{baseID(), f.alice().Element()}, StatusRequestDenied},
					{"BaseID", []*etree.Element{baseID()}, StatusRequestUnsupported},
				} {
					w := binding.serve(f, t, f.requestElement(t, binding.name, tc.identifiers...), signed)
					assertSubjectStatus(t, w, StatusRequester, tc.second)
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

	signed, err := signingContext.SignEnveloped(f.requestElement(t, HTTPPostBinding, f.alice().Element()))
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

func TestServeECPEncryptedSubject(t *testing.T) {
	setup := func(t *testing.T, signed, encryptionKey bool) (*IdentityProviderTest, *ecpSessionProvider, func(*AuthnRequest)) {
		t.Helper()

		test, provider := ecpTestIDP(t, nil)
		test.Config().Observer = test.Events
		provider.session.NameIDFormat = string(EmailAddressNameIDFormat)

		if signed {
			spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
			spConfig(&test.SP).SendUnsignedAuthnRequests = false
		}

		if encryptionKey {
			test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
				GetServiceProviderFunc: func(context.Context, string) (RegisteredServiceProvider, error) {
					metadata := test.SP.Metadata(context.Background())
					descriptor := &metadata.SPSSODescriptors[0]
					descriptor.AssertionConsumerServices = append(descriptor.AssertionConsumerServices,
						IndexedEndpoint{Binding: PAOSBinding, Location: ecpTestPAOSURL, Index: 3})

					return metadata, nil
				},
			}
		}

		encryptedID, err := idpEncrypter(t, test).encryptNameID(&NameID{Format: string(EmailAddressNameIDFormat), Value: "alice"})
		require.NoError(t, err)

		return test, provider, func(request *AuthnRequest) {
			request.NameIDPolicy = nil
			request.Subject = &Subject{EncryptedID: encryptedID}
		}
	}

	t.Run("signed", func(t *testing.T) {
		test, provider, mutate := setup(t, true, true)

		w, _ := serveECP(t, test, mutate)
		response := parseECPResponse(t, w)
		assert.Equal(t, response.Response.Status.StatusCode.Value, StatusSuccess)

		require.Len(t, provider.requests, 1)
		assert.True(t, provider.requests[0].SubjectEncrypted)
		assert.Equal(t, provider.requests[0].Request.Subject.NameID.Value, "alice")
		assertEncryptedIDIssued(t, test, provider.requests[0])
	})

	t.Run("unsigned", func(t *testing.T) {
		test, provider, mutate := setup(t, false, true)

		w, id := serveECP(t, test, mutate)
		assertECPStatus(t, w, id, StatusRequester, StatusRequestUnsupported)
		assert.Len(t, provider.requests, 0)
		assert.Len(t, eventsOfKind(test.Events, EventPrincipalUnidentified), 0)
	})

	t.Run("no encryption key", func(t *testing.T) {
		test, provider, mutate := setup(t, true, false)

		w, id := serveECP(t, test, mutate)
		assertECPStatus(t, w, id, StatusRequester, StatusRequestUnsupported)
		assert.Len(t, provider.requests, 0)
		assert.Len(t, eventsOfKind(test.Events, EventPrincipalUnidentified), 0)
	})
}

func TestEncryptedSubjectSurvivesResume(t *testing.T) {
	f := newEncryptedSubjectFixture(t)

	u, err := redirectURL(context.Background(), signatureTestSSOURL,
		f.requestElement(t, HTTPRedirectBinding, f.encrypted(t, f.alice())), "relay", &f.test.SP)
	require.NoError(t, err)

	first, err := NewIdpAuthnRequest(&f.test.IDP, httptest.NewRequest(http.MethodGet, u.String(), nil))
	require.NoError(t, err)
	require.NoError(t, first.Validate())
	assert.True(t, first.SubjectEncrypted)

	r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(first.ResumeFormValues().Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	f.test.IDP.ServeSSO(w, r)

	assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, StatusSuccess)
	require.Len(t, f.requests, 1)
	assert.Equal(t, *f.requests[0].Request.Subject.NameID, *f.alice())
	assertEncryptedIDIssued(t, f.test, f.requests[0])
}

type encryptedSubjectFixture struct {
	test *IdentityProviderTest

	requests []*IdpAuthnRequest

	metadata func(*EntityDescriptor)
}

func newEncryptedSubjectFixture(t *testing.T) *encryptedSubjectFixture {
	t.Helper()

	f := &encryptedSubjectFixture{test: signatureTestIDP(t)}

	f.test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, req *IdpAuthnRequest) *Session {
			f.requests = append(f.requests, req)

			return subjectSession()
		},
	}
	f.test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (RegisteredServiceProvider, error) {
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

func (f *encryptedSubjectFixture) alice() *NameID {
	return &NameID{Format: string(EmailAddressNameIDFormat), Value: "alice"}
}

func (f *encryptedSubjectFixture) requestElement(t *testing.T, binding string, identifiers ...*etree.Element) *etree.Element {
	t.Helper()

	unsigned := *cloneSP(&f.test.SP)
	spConfig(&unsigned).SignatureMethod = ""
	spConfig(&unsigned).SendUnsignedAuthnRequests = true

	request, err := unsigned.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, binding, HTTPPostBinding)
	require.NoError(t, err)

	request.NameIDPolicy = nil
	request.Subject = &Subject{}

	el := request.Element()

	subject := el.FindElement("./Subject")
	require.NotNil(t, subject)

	for _, identifier := range identifiers {
		subject.AddChild(identifier)
	}

	return el
}

func (f *encryptedSubjectFixture) encrypted(t *testing.T, nameID *NameID) *etree.Element {
	t.Helper()

	encryptedID, err := idpEncrypter(t, f.test).encryptNameID(nameID)
	require.NoError(t, err)

	return encryptedID
}

func (f *encryptedSubjectFixture) allowUnsigned() {
	edit := f.metadata

	f.metadata = func(metadata *EntityDescriptor) {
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
	events := eventsOfKind(f.test.Events, EventPrincipalUnidentified)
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

func sentAssertionEl(t *testing.T, test *IdentityProviderTest, req *IdpAuthnRequest) *etree.Element {
	t.Helper()

	require.NotNil(t, req.assertionEl)
	require.Equal(t, req.assertionEl.Tag, "EncryptedAssertion")

	assertionEl, err := spDecryptElement(context.Background(), &test.SP, req.assertionEl)
	require.NoError(t, err)

	return assertionEl
}

func assertEncryptedIDIssued(t *testing.T, test *IdentityProviderTest, req *IdpAuthnRequest) {
	t.Helper()

	assertionEl := sentAssertionEl(t, test, req)

	subjectEl := assertionEl.FindElement("./Subject")
	require.NotNil(t, subjectEl)
	assert.Nil(t, subjectEl.FindElement("./NameID"))
	assert.False(t, strings.Contains(elementToString(assertionEl), "alice"))

	encryptedID := subjectEl.FindElement("./EncryptedID")
	require.NotNil(t, encryptedID)

	decrypted, err := test.SP.DecryptNameID(context.Background(), encryptedID)
	require.NoError(t, err)
	assert.Equal(t, decrypted.Value, "alice")
	assert.Equal(t, decrypted.Format, string(EmailAddressNameIDFormat))
}
