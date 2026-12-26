// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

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
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

func TestServeSSOEncryptedSubject(t *testing.T) {
	for _, binding := range encryptedSubjectBindings {
		t.Run(binding.name, func(t *testing.T) {
			f := newEncryptedSubjectFixture(t)

			el := f.requestElement(t, binding.name, f.encrypted(t, f.alice()))
			assert.False(t, strings.Contains(samlcore.ElementToString(el), "alice"))

			var enforced []saml.NameID

			f.test.Config().SubjectEnforcer = subjectEnforcerFunc(func(req *AuthnRequest, session *saml.Session) error {
				enforced = append(enforced, *req.Request.Subject.NameID)

				return DefaultSubjectEnforcer{}.EnforceSubject(samlcore.RequestContext(req.HTTPRequest), req, session)
			})

			w := binding.serve(f, t, el, true)
			assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, saml.StatusSuccess)

			require.Len(t, f.requests, 1)

			req := f.requests[0]
			assert.True(t, req.SubjectEncrypted)
			require.NotNil(t, req.Request.Subject.NameID)
			assert.Equal(t, *req.Request.Subject.NameID, *f.alice())
			assert.Equal(t, enforced, []saml.NameID{*f.alice()})

			assertEncryptedIDIssued(t, f.test, req)
			assert.Len(t, f.unidentified(), 0)
		})
	}
}

func TestServeSSOPlainSubjectIsNotEncrypted(t *testing.T) {
	f := newEncryptedSubjectFixture(t)

	w := f.post(t, f.requestElement(t, saml.HTTPPostBinding, f.alice().Element()), true)
	assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, saml.StatusSuccess)

	require.Len(t, f.requests, 1)
	assert.False(t, f.requests[0].SubjectEncrypted)

	assertionEl := sentAssertionEl(t, f.test, f.requests[0])
	assert.NotNil(t, assertionEl.FindElement("./Subject/NameID"))
	assert.Nil(t, assertionEl.FindElement("./Subject/EncryptedID"))
}

func TestServeECPEncryptedSubject(t *testing.T) {
	setup := func(t *testing.T, signed, encryptionKey bool) (*IdentityProviderTest, *ecpSessionProvider, func(*saml.AuthnRequest)) {
		t.Helper()

		test, provider := ecpTestIDP(t, nil)
		test.Config().Observer = test.Events
		provider.session.NameIDFormat = string(saml.EmailAddressNameIDFormat)

		if signed {
			spConfig(&test.SP).SignatureMethod = dsig.RSASHA256SignatureMethod
			spConfig(&test.SP).SendUnsignedAuthnRequests = false
		}

		if encryptionKey {
			test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
				GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) {
					metadata := test.SP.Metadata(context.Background())
					descriptor := &metadata.SPSSODescriptors[0]
					descriptor.AssertionConsumerServices = append(descriptor.AssertionConsumerServices,
						saml.IndexedEndpoint{Binding: saml.PAOSBinding, Location: ecpTestPAOSURL, Index: 3})

					return metadata, nil
				},
			}
		}

		encryptedID, err := idpEncrypter(t, test).EncryptNameID(&saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "alice"})
		require.NoError(t, err)

		return test, provider, func(request *saml.AuthnRequest) {
			request.NameIDPolicy = nil
			request.Subject = &saml.Subject{EncryptedID: encryptedID}
		}
	}

	t.Run("signed", func(t *testing.T) {
		test, provider, mutate := setup(t, true, true)

		w, _ := serveECP(t, test, mutate)
		response := parseECPResponse(t, w)
		assert.Equal(t, response.Response.Status.StatusCode.Value, saml.StatusSuccess)

		require.Len(t, provider.requests, 1)
		assert.True(t, provider.requests[0].SubjectEncrypted)
		assert.Equal(t, provider.requests[0].Request.Subject.NameID.Value, "alice")
		assertEncryptedIDIssued(t, test, provider.requests[0])
	})

	t.Run("unsigned", func(t *testing.T) {
		test, provider, mutate := setup(t, false, true)

		w, id := serveECP(t, test, mutate)
		assertECPStatus(t, w, id, saml.StatusRequester, saml.StatusRequestUnsupported)
		assert.Len(t, provider.requests, 0)
		assert.Len(t, eventsOfKind(test.Events, saml.EventPrincipalUnidentified), 0)
	})

	t.Run("no encryption key", func(t *testing.T) {
		test, provider, mutate := setup(t, true, false)

		w, id := serveECP(t, test, mutate)
		assertECPStatus(t, w, id, saml.StatusRequester, saml.StatusRequestUnsupported)
		assert.Len(t, provider.requests, 0)
		assert.Len(t, eventsOfKind(test.Events, saml.EventPrincipalUnidentified), 0)
	})
}

func TestEncryptedSubjectSurvivesResume(t *testing.T) {
	f := newEncryptedSubjectFixture(t)

	u, err := redirectURL(context.Background(), signatureTestSSOURL,
		f.requestElement(t, saml.HTTPRedirectBinding, f.encrypted(t, f.alice())), "relay", &f.test.SP)
	require.NoError(t, err)

	first, err := NewAuthnRequest(&f.test.IDP, httptest.NewRequest(http.MethodGet, u.String(), nil))
	require.NoError(t, err)
	require.NoError(t, first.Validate())
	assert.True(t, first.SubjectEncrypted)

	r := httptest.NewRequest(http.MethodPost, signatureTestSSOURL, strings.NewReader(first.ResumeFormValues().Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	f.test.IDP.ServeSSO(w, r)

	assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, saml.StatusSuccess)
	require.Len(t, f.requests, 1)
	assert.Equal(t, *f.requests[0].Request.Subject.NameID, *f.alice())
	assertEncryptedIDIssued(t, f.test, f.requests[0])
}

type encryptedSubjectFixture struct {
	test *IdentityProviderTest

	requests []*AuthnRequest

	metadata func(*saml.EntityDescriptor)
}

func newEncryptedSubjectFixture(t *testing.T) *encryptedSubjectFixture {
	t.Helper()

	f := &encryptedSubjectFixture{test: signatureTestIDP(t)}

	f.test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(_ http.ResponseWriter, _ *http.Request, req *AuthnRequest) *saml.Session {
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

func (f *encryptedSubjectFixture) post(t *testing.T, el *etree.Element, signed bool) *httptest.ResponseRecorder {
	t.Helper()

	if signed {
		signingContext, err := samlsp.GetSigningContext(context.Background(), &f.test.SP)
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

func sentAssertionEl(t *testing.T, test *IdentityProviderTest, req *AuthnRequest) *etree.Element {
	t.Helper()

	require.NotNil(t, req.assertionEl)
	require.Equal(t, req.assertionEl.Tag, "EncryptedAssertion")

	assertionEl, err := spDecryptElement(context.Background(), &test.SP, req.assertionEl)
	require.NoError(t, err)

	return assertionEl
}

func assertEncryptedIDIssued(t *testing.T, test *IdentityProviderTest, req *AuthnRequest) {
	t.Helper()

	assertionEl := sentAssertionEl(t, test, req)

	subjectEl := assertionEl.FindElement("./Subject")
	require.NotNil(t, subjectEl)
	assert.Nil(t, subjectEl.FindElement("./NameID"))
	assert.False(t, strings.Contains(samlcore.ElementToString(assertionEl), "alice"))

	encryptedID := subjectEl.FindElement("./EncryptedID")
	require.NotNil(t, encryptedID)

	decrypted, err := test.SP.DecryptNameID(context.Background(), encryptedID)
	require.NoError(t, err)
	assert.Equal(t, decrypted.Value, "alice")
	assert.Equal(t, decrypted.Format, string(saml.EmailAddressNameIDFormat))
}
