// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlsp"
)

func TestServeSOAPLogoutSuccess(t *testing.T) {
	test, provider := soapLogoutTestIDP(t)
	r, id := soapLogoutRequest(t, &test.SP, nil)
	w := serveSOAPLogout(test, r)

	assert.Equal(t, w.Header().Get("Content-Type"), "text/xml; charset=utf-8")
	assert.Equal(t, w.Header().Get("Cache-Control"), "no-cache, no-store, must-revalidate, private")
	assert.Equal(t, w.Header().Get("Pragma"), "no-cache")

	response := soapLogoutResponse(t, w)
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Destination, "")
	require.NotNil(t, response.Issuer)
	assert.Equal(t, response.Issuer.Value, test.Config().MetadataURL.String())
	assertLogoutStatus(t, response, saml.StatusSuccess, "")

	require.Len(t, provider.lookups, 1)
	assert.Equal(t, provider.lookups[0].serviceProviderMetadata.EntityID, spConfig(&test.SP).MetadataURL.String())
	assert.Len(t, provider.terminated, 1)
}

func TestServeSOAPLogoutDestinationOptional(t *testing.T) {
	test, provider := soapLogoutTestIDP(t)
	r, id := soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) { request.Destination = "" })

	response := soapLogoutResponse(t, serveSOAPLogout(test, r))
	assert.Equal(t, response.InResponseTo, id)
	assertLogoutStatus(t, response, saml.StatusSuccess, "")
	assert.Len(t, provider.terminated, 1)
}

func TestServeSOAPLogoutRejects(t *testing.T) {
	testCases := []struct {
		name                        string
		have                        func(*testing.T, *IdentityProviderTest) (*http.Request, string)
		expectedTop, expectedSecond string
		expectedNoInResponseTo      bool
	}{
		{
			name: "Unsigned",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				unsigned := *cloneSP(&test.SP)
				spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil

				return soapLogoutRequest(t, &unsigned, nil)
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "SignedByAnotherServiceProvider",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				b := soapLogoutServiceProviderB(t, test)

				return soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) { request.Issuer.Value = spConfig(b).MetadataURL.String() })
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "UnknownIssuer",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				return soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) {
					request.Issuer.Value = "https://unknown.example.com/saml2/metadata"
				})
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "IssuerOfAnotherFormat",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				return soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) {
					request.Issuer.Format = string(saml.UnspecifiedNameIDFormat)
				})
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "SignatureOverAlteredContent",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				el, id := soapLogoutRequestElement(t, &test.SP, nil)
				body := bytes.Replace(soapLogoutEnvelope(t, el), []byte(">alice<"), []byte(">bob<"), 1)

				return soapLogoutPost(body), id
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "WrongDestination",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				return soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) { request.Destination = "https://idp.example.com/other" })
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "Expired",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				return soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) {
					request.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}
				})
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "Version30",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				return soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) { request.Version = "3.0" })
			},
			expectedTop: saml.StatusVersionMismatch, expectedSecond: saml.StatusRequestVersionTooHigh,
		},
		{
			name: "NoNameID",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				return soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) { request.NameID = nil })
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied,
		},
		{
			name: "BadID",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				return soapLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) { request.ID = "bad id" })
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestDenied, expectedNoInResponseTo: true,
		},
		{
			name: "NotALogoutRequest",
			have: func(t *testing.T, test *IdentityProviderTest) (*http.Request, string) {
				request, err := test.SP.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
				require.NoError(t, err)

				return soapLogoutPost(soapLogoutEnvelope(t, request.Element())), request.ID
			},
			expectedTop: saml.StatusRequester, expectedSecond: saml.StatusRequestUnsupported,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, provider := soapLogoutTestIDP(t)
			r, id := tc.have(t, test)

			response := soapLogoutResponse(t, serveSOAPLogout(test, r))
			assertLogoutStatus(t, response, tc.expectedTop, tc.expectedSecond)
			assert.True(t, statusSaysNothingOfTheRequest(response.Status))
			assert.Equal(t, response.Destination, "")

			if tc.expectedNoInResponseTo {
				assert.Equal(t, response.InResponseTo, "")
			} else {
				assert.Equal(t, response.InResponseTo, id)
			}

			assert.Len(t, provider.lookups, 0)
			assert.Len(t, provider.terminated, 0)
		})
	}
}

func TestServeSOAPLogoutServiceProviderLookupError(t *testing.T) {
	test, provider := soapLogoutTestIDP(t)
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) {
			return nil, errors.New("storage unavailable")
		},
	}
	r, id := soapLogoutRequest(t, &test.SP, nil)

	response := soapLogoutResponse(t, serveSOAPLogout(test, r))
	assert.Equal(t, response.InResponseTo, id)
	assertLogoutStatus(t, response, saml.StatusResponder, "")
	assert.Len(t, provider.terminated, 0)
}

func TestServeSOAPLogoutWithoutLogoutSessionProvider(t *testing.T) {
	test, _ := soapLogoutTestIDP(t)
	useSessionProvider(&test.IDP, &mockSessionProvider{})
	r, id := soapLogoutRequest(t, &test.SP, nil)

	response := soapLogoutResponse(t, serveSOAPLogout(test, r))
	assert.Equal(t, response.InResponseTo, id)
	assertLogoutStatus(t, response, saml.StatusResponder, "")
}

func TestServeSOAPLogoutLookupFailure(t *testing.T) {
	test, provider := soapLogoutTestIDP(t)
	provider.lookupError = errors.New("storage unavailable")
	r, _ := soapLogoutRequest(t, &test.SP, nil)

	response := soapLogoutResponse(t, serveSOAPLogout(test, r))
	assertLogoutStatus(t, response, saml.StatusResponder, "")
	assert.Len(t, provider.terminated, 0)
}

func TestServeSOAPLogoutTerminationFails(t *testing.T) {
	t.Run("Error", func(t *testing.T) {
		test, provider := soapLogoutTestIDP(t)
		provider.err = errors.New("alice has no session")
		r, _ := soapLogoutRequest(t, &test.SP, nil)

		response := soapLogoutResponse(t, serveSOAPLogout(test, r))
		assertLogoutStatus(t, response, saml.StatusResponder, "")
		assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	})

	t.Run("Partial", func(t *testing.T) {
		test, provider := soapLogoutTestIDP(t)
		provider.err = saml.ErrPartialLogout
		r, _ := soapLogoutRequest(t, &test.SP, nil)

		response := soapLogoutResponse(t, serveSOAPLogout(test, r))
		assertLogoutStatus(t, response, saml.StatusSuccess, saml.StatusPartialLogout)
	})
}

func TestServeSOAPLogoutDiscardsSessionHeaders(t *testing.T) {
	test, provider := soapLogoutTestIDP(t)
	r, _ := soapLogoutRequest(t, &test.SP, nil)
	w := serveSOAPLogout(test, r)

	assertLogoutStatus(t, soapLogoutResponse(t, w), saml.StatusSuccess, "")
	assert.Len(t, provider.terminated, 1)
	assert.Equal(t, w.Header().Get("Set-Cookie"), "")
}

func TestServeSOAPLogoutInheritedNamespacePrefix(t *testing.T) {
	t.Run("Signed", func(t *testing.T) {
		test, provider := soapLogoutTestIDP(t)
		el, id := soapLogoutRequestElement(t, &test.SP, nil)

		response := soapLogoutResponse(t, serveSOAPLogout(test, soapLogoutInheritedNamespaces(t, el)))
		assert.Equal(t, response.InResponseTo, id)
		assertLogoutStatus(t, response, saml.StatusSuccess, "")
		assert.Len(t, provider.terminated, 1)
	})

	t.Run("Unsigned", func(t *testing.T) {
		test, provider := soapLogoutTestIDP(t)
		unsigned := *cloneSP(&test.SP)
		spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil
		el, id := soapLogoutRequestElement(t, &unsigned, nil)

		response := soapLogoutResponse(t, serveSOAPLogout(test, soapLogoutInheritedNamespaces(t, el)))
		assert.Equal(t, response.InResponseTo, id)
		assertLogoutStatus(t, response, saml.StatusRequester, saml.StatusRequestDenied)
		assert.Len(t, provider.terminated, 0)
	})
}

func TestServeSOAPLogoutFaults(t *testing.T) {
	t.Run("Method", func(t *testing.T) {
		test, _ := soapLogoutTestIDP(t)
		w := serveSOAPLogout(test, httptest.NewRequest(http.MethodGet, soapLogoutTestURL, nil))
		assert.Equal(t, w.Code, http.StatusMethodNotAllowed)
		assert.Equal(t, w.Header().Get("Allow"), http.MethodPost)
	})

	t.Run("ContentType", func(t *testing.T) {
		test, provider := soapLogoutTestIDP(t)
		r, _ := soapLogoutRequest(t, &test.SP, nil)
		r.Header.Set("Content-Type", "application/json")
		assert.Equal(t, soapFaultCode(t, serveSOAPLogout(test, r)), "soapenv:Client")
		assert.Len(t, provider.terminated, 0)
	})

	t.Run("MustUnderstand", func(t *testing.T) {
		test, provider := soapLogoutTestIDP(t)
		el, _ := soapLogoutRequestElement(t, &test.SP, nil)
		doc := etree.NewDocument()
		doc.SetRoot(el)
		message, err := doc.WriteToString()
		require.NoError(t, err)

		body := soapTestEnvelope(soapTestHeader(`soapenv:mustUnderstand="1"`), message)
		w := serveSOAPLogout(test, soapLogoutPost([]byte(body)))
		assert.Equal(t, soapFaultCode(t, w), "soapenv:MustUnderstand")
		assert.Len(t, provider.terminated, 0)
	})

	t.Run("SignerFails", func(t *testing.T) {
		test, _ := soapLogoutTestIDP(t)
		signer := &failingSigner{Signer: test.Key}
		test.Config().SigningKeys[0].Signer = signer
		r, _ := soapLogoutRequest(t, &test.SP, nil)
		w := serveSOAPLogout(test, r)

		assert.True(t, signer.calls > 0)
		assert.Equal(t, soapFaultCode(t, w), "soapenv:Server")
		assert.False(t, strings.Contains(w.Body.String(), "LogoutResponse"))
	})

	t.Run("NoSigner", func(t *testing.T) {
		test, _ := soapLogoutTestIDP(t)
		test.Config().SigningKeys[0].Signer = nil
		r, _ := soapLogoutRequest(t, &test.SP, nil)
		w := serveSOAPLogout(test, r)
		assert.Equal(t, soapFaultCode(t, w), "soapenv:Server")
		assert.False(t, strings.Contains(w.Body.String(), "LogoutResponse"))
	})
}

func TestMetadataSOAPLogoutURL(t *testing.T) {
	soapEndpoint := saml.Endpoint{Binding: saml.SOAPBinding, Location: soapLogoutTestURL}
	frontChannel := []saml.Endpoint{
		{Binding: saml.HTTPRedirectBinding, Location: logoutTestSLOURL},
		{Binding: saml.HTTPPostBinding, Location: logoutTestSLOURL},
		{Binding: saml.HTTPPostSimpleSignBinding, Location: logoutTestSLOURL},
	}

	t.Run("Listed", func(t *testing.T) {
		test, _ := soapLogoutTestIDP(t)
		services := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].SingleLogoutServices
		assert.Equal(t, services, append(append([]saml.Endpoint{}, frontChannel...), soapEndpoint))
	})

	t.Run("WithoutLogoutURL", func(t *testing.T) {
		test, _ := soapLogoutTestIDP(t)
		test.Config().LogoutURL = mustParseURL("")
		services := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].SingleLogoutServices
		assert.Equal(t, services, []saml.Endpoint{soapEndpoint})
	})

	t.Run("WithoutLogoutSessionProvider", func(t *testing.T) {
		test, _ := soapLogoutTestIDP(t)
		useSessionProvider(&test.IDP, &mockSessionProvider{})
		services := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].SingleLogoutServices
		assert.Equal(t, services, frontChannel)
	})

	t.Run("Unset", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		services := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].SingleLogoutServices
		assert.Equal(t, services, frontChannel)
	})

	t.Run("Handler", func(t *testing.T) {
		test, provider := soapLogoutTestIDP(t)
		r, id := soapLogoutRequest(t, &test.SP, nil)
		w := httptest.NewRecorder()
		test.IDP.Handler(context.Background()).ServeHTTP(w, r)

		response := soapLogoutResponse(t, w)
		assert.Equal(t, response.InResponseTo, id)
		assertLogoutStatus(t, response, saml.StatusSuccess, "")
		assert.Len(t, provider.terminated, 1)
	})

	t.Run("HandlerSharedPath", func(t *testing.T) {
		test, provider := soapLogoutTestIDP(t)
		test.Config().LogoutURL = test.Config().SOAPLogoutURL
		handler := test.IDP.Handler(context.Background())

		r, id := soapLogoutRequest(t, &test.SP, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)

		response := soapLogoutResponse(t, w)
		assert.Equal(t, response.InResponseTo, id)
		assertLogoutStatus(t, response, saml.StatusSuccess, "")
		assert.Len(t, provider.terminated, 1)

		w = httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, soapLogoutTestURL, nil))
		assert.Equal(t, w.Code, http.StatusBadRequest)
		assert.Len(t, provider.terminated, 1)
	})

	t.Run("HandlerEmptyPath", func(t *testing.T) {
		test, _ := soapLogoutTestIDP(t)
		test.Config().SOAPLogoutURL = mustParseURL("https://idp.example.com")

		r, id := soapLogoutRequest(t, &test.SP, nil)
		w := httptest.NewRecorder()
		test.IDP.Handler(context.Background()).ServeHTTP(w, r)

		response := soapLogoutResponse(t, w)
		assert.Equal(t, response.InResponseTo, id)
	})
}

func soapLogoutTestIDP(t *testing.T) (*IdentityProviderTest, *logoutSessionProvider) {
	t.Helper()

	test, provider := logoutTestIDP(t)
	test.Config().SOAPLogoutURL = mustParseURL(soapLogoutTestURL)
	test.Config().Observer = logObserver(io.Discard)

	return test, provider
}

func soapLogoutRequestElement(t *testing.T, sp *samlsp.Provider, mutate func(*saml.LogoutRequest)) (*etree.Element, string) {
	t.Helper()

	unsigned := *cloneSP(sp)
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil
	request, err := unsigned.MakeLogoutRequest(context.Background(), soapLogoutTestURL, "alice")
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	if spConfig(sp).SignatureMethod != "" {
		require.NoError(t, sp.SignLogoutRequest(context.Background(), request))
	}

	return request.Element(), request.ID
}

func soapLogoutEnvelope(t *testing.T, message *etree.Element) []byte {
	t.Helper()

	doc, envelope := xmlutil.NewSOAPEnvelope()
	envelope.CreateElement("soapenv:Body").AddChild(message)

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}

func soapLogoutPost(body []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, soapLogoutTestURL, bytes.NewReader(body))
	r.Header.Set("Content-Type", "text/xml")

	return r
}

func soapLogoutRequest(t *testing.T, sp *samlsp.Provider, mutate func(*saml.LogoutRequest)) (*http.Request, string) {
	t.Helper()

	el, id := soapLogoutRequestElement(t, sp, mutate)

	return soapLogoutPost(soapLogoutEnvelope(t, el)), id
}

func serveSOAPLogout(test *IdentityProviderTest, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	test.IDP.ServeSOAPLogout(w, r)

	return w
}

func soapLogoutResponse(t *testing.T, w *httptest.ResponseRecorder) *saml.LogoutResponse {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	envelope := soapTestParseResponse(t, w)

	var body *etree.Element

	for _, child := range envelope.ChildElements() {
		if child.Tag == "Body" && child.NamespaceURI() == xmlutil.SOAPEnvelopeNS {
			body = child
		}
	}

	require.NotNil(t, body)
	require.Len(t, body.ChildElements(), 1)

	message := samlcore.DetachSOAPBodyChild(body.ChildElements()[0])
	assert.Equal(t, message.Tag, "LogoutResponse")

	verified, err := sigverify.VerifyEnveloped(message, sigverify.CertificateKeys([]*x509.Certificate{mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))}), anySignaturePolicy)
	require.NoError(t, err)

	response := &saml.LogoutResponse{}
	require.NoError(t, samlcore.UnmarshalElement(verified, response))

	return response
}

func soapFaultCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()

	require.Equal(t, w.Code, http.StatusInternalServerError, "body: %s", w.Body.String())

	envelope := soapTestParseResponse(t, w)

	fault := envelope.FindElement("./Body/Fault/faultcode")
	require.True(t, fault != nil, "body: %s", w.Body.String())

	return fault.Text()
}

func assertLogoutStatus(t *testing.T, response *saml.LogoutResponse, top, second string) {
	t.Helper()

	assert.Equal(t, response.Status.StatusCode.Value, top)

	if second == "" {
		assert.Nil(t, response.Status.StatusCode.StatusCode)

		return
	}

	require.NotNil(t, response.Status.StatusCode.StatusCode)
	assert.Equal(t, response.Status.StatusCode.StatusCode.Value, second)
}

func soapLogoutServiceProviderB(t *testing.T, test *IdentityProviderTest) *samlsp.Provider {
	t.Helper()

	b := *cloneSP(&test.SP)
	spConfig(&b).MetadataURL = mustParseURL("https://sp-b.example.com/saml2/metadata")
	spConfig(&b).AcsURL = mustParseURL("https://sp-b.example.com/saml2/acs")
	spConfig(&b).Key, spConfig(&b).Certificate = propagationServiceProviderKey(t)

	a := &test.SP

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			for _, sp := range []*samlsp.Provider{a, &b} {
				if serviceProviderID == spConfig(sp).MetadataURL.String() {
					return sp.Metadata(context.Background()), nil
				}
			}

			return nil, os.ErrNotExist
		},
	}

	return &b
}

func soapLogoutInheritedNamespaces(t *testing.T, el *etree.Element) *http.Request {
	t.Helper()

	doc, envelope := xmlutil.NewSOAPEnvelope()

	for _, prefix := range []string{"samlp", "saml"} {
		attr := el.SelectAttr("xmlns:" + prefix)
		require.NotNil(t, attr)
		envelope.CreateAttr("xmlns:"+prefix, attr.Value)
		el.RemoveAttr("xmlns:" + prefix)
	}

	envelope.CreateElement("soapenv:Body").AddChild(el)

	buf, err := doc.WriteToBytes()
	require.NoError(t, err)
	require.False(t, bytes.Contains(buf, []byte(`<samlp:LogoutRequest xmlns:`)), "%s", buf)

	return soapLogoutPost(buf)
}
