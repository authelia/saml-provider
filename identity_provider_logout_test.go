// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/internal/timeutil"
)

func TestServeSLORedirect(t *testing.T) {
	test, provider := logoutTestIDP(t)
	r, id := redirectLogoutRequest(t, &test.SP, func(request *LogoutRequest) {
		request.SessionIndexes = []SessionIndex{{Value: "one"}, {Value: "two"}}
	})
	w := serveSLO(test, r)

	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, spConfig(&test.SP).SloURL.String())
	assert.Equal(t, location.Query().Get("RelayState"), "relay")
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	assert.True(t, response.Signature == nil, "the signature is in the query")
	assert.NoError(t, test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	assert.True(t, strings.Contains(w.Header().Get("Set-Cookie"), "session="))

	require.Len(t, provider.lookups, 1)
	lookup := provider.lookups[0]
	assert.Equal(t, lookup.Request.NameID.Value, "alice")
	assert.Equal(t, lookup.Request.SessionIndexes, []SessionIndex{{Value: "one"}, {Value: "two"}})
	assert.Equal(t, lookup.serviceProviderMetadata.EntityID, spConfig(&test.SP).MetadataURL.String())
	assert.Equal(t, lookup.RelayState, "relay")
	assert.Len(t, provider.terminated, 1)
}

func TestServeSLOPost(t *testing.T) {
	test, provider := logoutTestIDP(t)
	r, id := postLogoutRequest(t, &test.SP, nil)
	w := serveSLO(test, r)

	encoded, relayState, response := postedLogoutResponse(t, w)
	assert.Equal(t, relayState, "relay")
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Destination, spConfig(&test.SP).SloURL.String())
	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	assert.NotNil(t, response.Signature)
	assert.NoError(t, test.SP.ValidateLogoutResponseForm(context.Background(), encoded, []string{id}))

	buf, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(buf))
	children := doc.Root().ChildElements()
	require.True(t, len(children) >= 2)
	assert.Equal(t, children[0].Tag, "Issuer")
	assert.Equal(t, children[1].Tag, "Signature")
	assert.True(t, strings.Contains(w.Header().Get("Cache-Control"), "no-store"))
	assert.Len(t, provider.terminated, 1)
}

func TestServeSLOChoosesResponseEndpoint(t *testing.T) {
	t.Run("post only", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		spConfig(&test.SP).LogoutBindings = []string{HTTPPostBinding}
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		_, _, response := postedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	})

	t.Run("redirect only", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		spConfig(&test.SP).LogoutBindings = []string{HTTPRedirectBinding}
		r, _ := postLogoutRequest(t, &test.SP, nil)
		_, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	})

	t.Run("response location", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		metadata := test.SP.Metadata(context.Background())
		metadata.SPSSODescriptors[0].SingleLogoutServices = []Endpoint{{
			Binding:          HTTPRedirectBinding,
			Location:         "https://sp.example.com/saml2/slo-request",
			ResponseLocation: "https://sp.example.com/saml2/slo-response",
		}}
		test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
			GetServiceProviderFunc: func(context.Context, string) (RegisteredServiceProvider, error) { return metadata, nil },
		}
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		location, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, location.Path, "/saml2/slo-response")
		assert.Equal(t, response.Destination, "https://sp.example.com/saml2/slo-response")
	})

	t.Run("no endpoint", func(t *testing.T) {
		test, provider := logoutTestIDP(t)
		spConfig(&test.SP).LogoutBindings = nil
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		assert.Equal(t, serveSLO(test, r).Code, http.StatusBadRequest)
		assert.Len(t, provider.terminated, 0)
	})
}

func TestServeSLORejectsUnauthenticatedRequests(t *testing.T) {
	for name, request := range map[string]func(*testing.T, *IdentityProviderTest) *http.Request{
		"unsigned redirect": func(t *testing.T, test *IdentityProviderTest) *http.Request {
			unsigned := *cloneSP(&test.SP)
			spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil
			r, _ := redirectLogoutRequest(t, &unsigned, nil)

			return r
		},
		"unsigned post": func(t *testing.T, test *IdentityProviderTest) *http.Request {
			unsigned := *cloneSP(&test.SP)
			spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil
			r, _ := postLogoutRequest(t, &unsigned, nil)

			return r
		},
		"redirect signed by another key": func(t *testing.T, test *IdentityProviderTest) *http.Request {
			other := serviceProviderWithOtherKey(t, test)
			r, _ := redirectLogoutRequest(t, &other, nil)

			return r
		},
		"post signed by another key": func(t *testing.T, test *IdentityProviderTest) *http.Request {
			other := serviceProviderWithOtherKey(t, test)
			r, _ := postLogoutRequest(t, &other, nil)

			return r
		},
		"altered relay state": func(t *testing.T, test *IdentityProviderTest) *http.Request {
			r, _ := redirectLogoutRequest(t, &test.SP, nil)
			r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "RelayState=relay", "RelayState=other", 1)

			return r
		},
		"altered post": func(t *testing.T, test *IdentityProviderTest) *http.Request {
			r, _ := postLogoutRequest(t, &test.SP, nil)
			require.NoError(t, r.ParseForm())
			body, err := base64.StdEncoding.DecodeString(r.PostForm.Get("SAMLRequest"))
			require.NoError(t, err)

			return postLogoutBody(bytes.Replace(body, []byte(">alice<"), []byte(">bob<"), 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			test, provider := logoutTestIDP(t)
			w := serveSLO(test, request(t, test))
			assert.Equal(t, w.Code, http.StatusBadRequest)
			assert.Len(t, provider.terminated, 0)
			assert.Equal(t, w.Header().Get("Set-Cookie"), "")
		})
	}
}

func TestServeSLOVersionMismatch(t *testing.T) {
	requestStageLogoutStatus(t, func(r *LogoutRequest) { r.Version = "3.0" }, StatusVersionMismatch, StatusRequestVersionTooHigh)
}

func TestServeSLOVersionTooLow(t *testing.T) {
	requestStageLogoutStatus(t, func(r *LogoutRequest) { r.Version = "1.1" }, StatusVersionMismatch, StatusRequestVersionTooLow)
}

func TestServeSLOExpiredDenied(t *testing.T) {
	requestStageLogoutStatus(t, func(r *LogoutRequest) { r.IssueInstant = RelaxedTime{Time: r.IssueInstant.Add(-time.Hour)} }, StatusRequester, StatusRequestDenied)
}

func TestServeSLOFutureDenied(t *testing.T) {
	requestStageLogoutStatus(t, func(r *LogoutRequest) { r.IssueInstant = RelaxedTime{Time: r.IssueInstant.Add(time.Hour)} }, StatusRequester, StatusRequestDenied)
}

func TestServeSLONotOnOrAfterDenied(t *testing.T) {
	for name, offset := range map[string]time.Duration{"past": -time.Hour, "skew ago": -timeutil.DefaultMaxClockSkew} {
		t.Run(name, func(t *testing.T) {
			requestStageLogoutStatus(t, func(r *LogoutRequest) {
				notOnOrAfter := testNow().Add(offset)
				r.NotOnOrAfter = &RelaxedTime{Time: notOnOrAfter}
			}, StatusRequester, StatusRequestDenied)
		})
	}
}

func TestServeSLONotOnOrAfterAllowsClockSkew(t *testing.T) {
	for name, offset := range map[string]time.Duration{"now": 0, "within skew": -timeutil.DefaultMaxClockSkew + time.Second} {
		t.Run(name, func(t *testing.T) {
			test, provider := logoutTestIDP(t)
			r, _ := redirectLogoutRequest(t, &test.SP, func(r *LogoutRequest) {
				notOnOrAfter := testNow().Add(offset)
				r.NotOnOrAfter = &RelaxedTime{Time: notOnOrAfter}
			})
			_, response := redirectedLogoutResponse(t, serveSLO(test, r))
			assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
			assert.Equal(t, provider.terminated, provider.sessions)
		})
	}
}

func TestServeSLOWrongDestinationDenied(t *testing.T) {
	requestStageLogoutStatus(t, func(r *LogoutRequest) { r.Destination = "https://idp.example.com/saml/sso" }, StatusRequester, StatusRequestDenied)
}

func TestServeSLONoSLOEndpointStays400(t *testing.T) {
	test, provider := logoutTestIDP(t)
	spConfig(&test.SP).LogoutBindings = nil
	r, _ := redirectLogoutRequest(t, &test.SP, func(r *LogoutRequest) { r.Version = "3.0" })
	assert.Equal(t, serveSLO(test, r).Code, http.StatusBadRequest)
	assert.Len(t, provider.terminated, 0)
}

func TestServeSLORejectsInvalidRequests(t *testing.T) {
	for name, mutate := range map[string]func(*LogoutRequest){
		"no destination": func(r *LogoutRequest) { r.Destination = "" },
		"invalid id":     func(r *LogoutRequest) { r.ID = "a b" },
		"no issuer":      func(r *LogoutRequest) { r.Issuer = nil },
		"unknown issuer": func(r *LogoutRequest) { r.Issuer.Value = "https://other.example.com/metadata" },
		"issuer of another format": func(r *LogoutRequest) {
			r.Issuer.Format = string(UnspecifiedNameIDFormat)
		},
		"no name id":    func(r *LogoutRequest) { r.NameID = nil },
		"empty name id": func(r *LogoutRequest) { r.NameID.Value = "" },
		"oversized":     func(r *LogoutRequest) { r.NameID.Value = strings.Repeat("a", maxAuthnRequestSize) },
	} {
		t.Run(name, func(t *testing.T) {
			for binding, request := range map[string]func(*testing.T, *ServiceProvider, func(*LogoutRequest)) (*http.Request, string){
				"redirect": redirectLogoutRequest,
				"post":     postLogoutRequest,
			} {
				t.Run(binding, func(t *testing.T) {
					test, provider := logoutTestIDP(t)
					r, _ := request(t, &test.SP, mutate)
					assert.Equal(t, serveSLO(test, r).Code, http.StatusBadRequest)
					assert.Len(t, provider.terminated, 0)
				})
			}
		})
	}

	t.Run("method", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		w := serveSLO(test, httptest.NewRequest(http.MethodPut, logoutTestSLOURL, nil))
		assert.Equal(t, w.Code, http.StatusBadRequest)
	})
}

func TestServeSLOUsesSignedContent(t *testing.T) {
	test, provider := logoutTestIDP(t)
	r, id := postLogoutRequest(t, &test.SP, func(request *LogoutRequest) {
		request.IssueInstant = RelaxedTime{Time: request.IssueInstant.Add(-time.Hour)}
	})
	require.NoError(t, r.ParseForm())
	body, err := base64.StdEncoding.DecodeString(r.PostForm.Get("SAMLRequest"))
	require.NoError(t, err)

	now := testNow().UTC().Format(timeutil.TimeFormat)
	end := bytes.IndexByte(body, '>')
	smuggled := append(append(append([]byte{}, body[:end]...), []byte(` xmlns:IssueInstant="`+now+`"`)...), body[end:]...)
	require.False(t, bytes.Equal(body, smuggled))

	w := serveSLO(test, postLogoutBody(smuggled))
	_, _, response := postedLogoutResponse(t, w)
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, StatusRequester)

	if assert.True(t, response.Status.StatusCode.StatusCode != nil) {
		assert.Equal(t, response.Status.StatusCode.StatusCode.Value, StatusRequestDenied)
	}

	assert.Len(t, provider.terminated, 0)
}

func TestServeSLOTerminatesEverySession(t *testing.T) {
	test, provider := logoutTestIDP(t)
	provider.sessions = []*Session{{ID: "session-one", NameID: "alice"}, {ID: "session-two", NameID: "alice"}}
	r, id := redirectLogoutRequest(t, &test.SP, nil)
	location, response := redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.NoError(t, test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	assert.Equal(t, provider.terminated, provider.sessions)
}

func TestServeSLONoSessionIsSuccess(t *testing.T) {
	test, provider := logoutTestIDP(t)
	provider.sessions = nil
	r, id := redirectLogoutRequest(t, &test.SP, nil)
	location, response := redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
	assert.NoError(t, test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	assert.Len(t, provider.lookups, 1)
	assert.Len(t, provider.terminated, 0)
}

func TestServeSLOLookupFailure(t *testing.T) {
	test, provider := logoutTestIDP(t)
	provider.lookupError = errors.New("storage unavailable")
	r, _ := redirectLogoutRequest(t, &test.SP, nil)
	_, response := redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	assert.Len(t, provider.terminated, 0)
}

func TestServeSLOWithASeparateSessionProvider(t *testing.T) {
	test, provider := logoutTestIDP(t)
	test.Config().SessionProvider = &mockSessionProvider{}

	r, _ := redirectLogoutRequest(t, &test.SP, nil)
	_, response := redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, StatusSuccess, response.Status.StatusCode.Value)
	assert.Len(t, provider.terminated, 1)

	test.Config().SessionProvider, test.Store().LogoutSessionProvider = provider, nil

	r, _ = redirectLogoutRequest(t, &test.SP, nil)
	_, response = redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, StatusResponder, response.Status.StatusCode.Value)
	assert.Len(t, provider.terminated, 1)
}

func TestServeSLOReportsTerminationFailure(t *testing.T) {
	t.Run("not supported", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		useSessionProvider(&test.IDP, &mockSessionProvider{})
		r, id := redirectLogoutRequest(t, &test.SP, nil)
		location, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.InResponseTo, id)
		assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)

		err := test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id})
		assert.ErrorContains(t, privateError(err), "status code")
	})

	t.Run("error", func(t *testing.T) {
		test, provider := logoutTestIDP(t)
		provider.err = errors.New("alice has no session")
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		_, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.Status.StatusCode.Value, StatusResponder)
		assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	})

	t.Run("partial", func(t *testing.T) {
		test, provider := logoutTestIDP(t)
		provider.err = ErrPartialLogout
		r, id := redirectLogoutRequest(t, &test.SP, nil)
		location, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.Status.StatusCode.Value, StatusSuccess)
		require.NotNil(t, response.Status.StatusCode.StatusCode)
		assert.Equal(t, response.Status.StatusCode.StatusCode.Value, StatusPartialLogout)
		assert.ErrorIs(t, test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}), ErrPartialLogout)
	})
}

func TestServeSLOSignsWithECDSA(t *testing.T) {
	test, _ := logoutTestIDP(t)
	key, certificate := ecdsaIdentityProviderKey(t, test)
	test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = key, certificate
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	for binding, request := range map[string]func(*testing.T, *ServiceProvider, func(*LogoutRequest)) (*http.Request, string){
		"redirect": redirectLogoutRequest,
		"post":     postLogoutRequest,
	} {
		t.Run(binding, func(t *testing.T) {
			spConfig(&test.SP).LogoutBindings = []string{HTTPRedirectBinding}
			if binding == "post" {
				spConfig(&test.SP).LogoutBindings = []string{HTTPPostBinding}
			}

			r, id := request(t, &test.SP, nil)

			w := serveSLO(test, r)
			if binding == "post" {
				encoded, _, _ := postedLogoutResponse(t, w)
				assert.NoError(t, test.SP.ValidateLogoutResponseForm(context.Background(), encoded, []string{id}))

				return
			}

			location, _ := redirectedLogoutResponse(t, w)
			assert.Equal(t, location.Query().Get("SigAlg"), dsig.ECDSASHA256SignatureMethod)
			assert.NoError(t, test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
		})
	}
}

func TestIdentityProviderLogoutMetadataAndHandler(t *testing.T) {
	test, provider := logoutTestIDP(t)
	services := test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].SingleLogoutServices
	assert.Equal(t, services, []Endpoint{
		{Binding: HTTPRedirectBinding, Location: logoutTestSLOURL},
		{Binding: HTTPPostBinding, Location: logoutTestSLOURL},
		{Binding: HTTPPostSimpleSignBinding, Location: logoutTestSLOURL},
	})

	r, _ := redirectLogoutRequest(t, &test.SP, nil)
	w := httptest.NewRecorder()
	test.IDP.Handler(context.Background()).ServeHTTP(w, r)
	assert.Equal(t, w.Code, http.StatusFound)
	assert.Len(t, provider.terminated, 1)
}

func TestLogoutRequestSessionIndexes(t *testing.T) {
	request := LogoutRequest{
		ID:             "id",
		Version:        "2.0",
		IssueInstant:   RelaxedTime{Time: testNow()},
		NameID:         &NameID{Value: "alice"},
		SessionIndexes: []SessionIndex{{Value: "one"}, {Value: "two"}},
	}
	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	buf, err := doc.WriteToBytes()
	require.NoError(t, err)
	assert.Equal(t, strings.Count(string(buf), "<samlp:SessionIndex"), 2)

	var parsed LogoutRequest
	require.NoError(t, xml.Unmarshal(buf, &parsed))
	assert.Equal(t, parsed.SessionIndexes, request.SessionIndexes)

	const assertionNamespace = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id" Version="2.0"><saml:SessionIndex>wrong</saml:SessionIndex></samlp:LogoutRequest>`

	parsed = LogoutRequest{}
	require.NoError(t, xml.Unmarshal([]byte(assertionNamespace), &parsed))
	assert.Len(t, parsed.SessionIndexes, 0)
}

type logoutSessionProvider struct {
	mockSessionProvider
	sessions    []*Session
	lookups     []*IdpLogoutRequest
	terminated  []*Session
	lookupError error
	err         error
}

func (p *logoutSessionProvider) GetLogoutSessions(_ context.Context, _ *http.Request, req *IdpLogoutRequest) ([]*Session, error) {
	p.lookups = append(p.lookups, req)

	return p.sessions, p.lookupError
}

func (p *logoutSessionProvider) TerminateSession(_ context.Context, w http.ResponseWriter, _ *http.Request, session *Session) error {
	p.terminated = append(p.terminated, session)

	http.SetCookie(w, &http.Cookie{Name: "session", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})

	return p.err
}

func logoutTestIDP(t *testing.T) (*IdentityProviderTest, *logoutSessionProvider) {
	t.Helper()
	test := signatureTestIDP(t)
	test.Config().LogoutURL = mustParseURL(logoutTestSLOURL)
	spConfig(&test.SP).SloURL = mustParseURL("https://sp.example.com/saml2/slo")
	spConfig(&test.SP).LogoutBindings = []string{HTTPRedirectBinding, HTTPPostBinding}
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	provider := &logoutSessionProvider{sessions: []*Session{{ID: "session-one", NameID: "alice", Index: "index-one"}}}
	useSessionProvider(&test.IDP, provider)

	return test, provider
}

func serveSLO(test *IdentityProviderTest, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	test.IDP.ServeSLO(w, r)

	return w
}

func redirectLogoutRequest(t *testing.T, sp *ServiceProvider, mutate func(*LogoutRequest)) (*http.Request, string) {
	t.Helper()

	request, err := sp.MakeLogoutRequest(context.Background(), logoutTestSLOURL, "alice")
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	unsigned := *request
	unsigned.Signature = nil
	u, err := redirectURL(context.Background(), logoutTestSLOURL, unsigned.Element(), "relay", sp)
	require.NoError(t, err)

	return httptest.NewRequest(http.MethodGet, u.String(), nil), request.ID
}

func postLogoutRequest(t *testing.T, sp *ServiceProvider, mutate func(*LogoutRequest)) (*http.Request, string) {
	t.Helper()

	unsigned := *cloneSP(sp)
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil
	request, err := unsigned.MakeLogoutRequest(context.Background(), logoutTestSLOURL, "alice")
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	if spConfig(sp).SignatureMethod != "" {
		require.NoError(t, sp.SignLogoutRequest(context.Background(), request))
	}

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	return postLogoutBody(body), request.ID
}

func postLogoutBody(body []byte) *http.Request {
	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(body)}, "RelayState": {"relay"}}
	r := httptest.NewRequest(http.MethodPost, logoutTestSLOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}

func redirectedLogoutResponse(t *testing.T, w *httptest.ResponseRecorder) (*url.URL, LogoutResponse) {
	t.Helper()
	require.Equal(t, w.Code, http.StatusFound, "body: %s", w.Body.String())
	location, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	compressed, err := base64.StdEncoding.DecodeString(location.Query().Get("SAMLResponse"))
	require.NoError(t, err)
	buf, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	require.NoError(t, err)

	var response LogoutResponse
	require.NoError(t, xml.Unmarshal(buf, &response))

	return location, response
}

func postedLogoutResponse(t *testing.T, w *httptest.ResponseRecorder) (string, string, LogoutResponse) {
	t.Helper()
	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	body := w.Body.String()
	field := func(name string) string {
		marker := `name="` + name + `" value="`
		start := strings.Index(body, marker)
		require.True(t, start >= 0, "no %s in %q", name, body)
		value, _, _ := strings.Cut(body[start+len(marker):], `"`)

		return html.UnescapeString(value)
	}
	encoded := field("SAMLResponse")
	buf, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)

	var response LogoutResponse
	require.NoError(t, xml.Unmarshal(buf, &response))

	return encoded, field("RelayState"), response
}

func requestStageLogoutStatus(t *testing.T, mutate func(*LogoutRequest), top, second string) {
	t.Helper()

	for binding, request := range map[string]func(*testing.T, *ServiceProvider, func(*LogoutRequest)) (*http.Request, string){
		"redirect": redirectLogoutRequest,
		"post":     postLogoutRequest,
	} {
		t.Run(binding, func(t *testing.T) {
			test, provider := logoutTestIDP(t)
			r, id := request(t, &test.SP, mutate)
			w := serveSLO(test, r)

			var response LogoutResponse

			if binding == "redirect" {
				_, response = redirectedLogoutResponse(t, w)
			} else {
				_, _, response = postedLogoutResponse(t, w)
			}

			assert.Equal(t, response.InResponseTo, id)
			assert.Equal(t, response.Status.StatusCode.Value, top)

			if second == "" {
				assert.Nil(t, response.Status.StatusCode.StatusCode)
			} else if assert.True(t, response.Status.StatusCode.StatusCode != nil) {
				assert.Equal(t, response.Status.StatusCode.StatusCode.Value, second)
			}

			assert.Len(t, provider.lookups, 0)
			assert.Len(t, provider.terminated, 0)
		})
	}
}

func ecdsaIdentityProviderKey(t *testing.T, test *IdentityProviderTest) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()

	key := testcert.ECDSA(t, elliptic.P256())

	return key, testcert.New(t, key, testcert.CommonName("idp"), testcert.Validity(test.SPCertificate.NotBefore.Add(-time.Hour), test.SPCertificate.NotBefore.Add(time.Hour)))
}
