// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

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

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/testcert"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlidp"
)

func TestServeSLOChoosesResponseEndpoint(t *testing.T) {
	t.Run("post only", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		spConfig(&test.SP).LogoutBindings = []string{saml.HTTPPostBinding}
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		_, _, response := postedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	})

	t.Run("redirect only", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		spConfig(&test.SP).LogoutBindings = []string{saml.HTTPRedirectBinding}
		r, _ := postLogoutRequest(t, &test.SP, nil)
		_, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	})

	t.Run("response location", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		metadata := test.SP.Metadata(context.Background())
		metadata.SPSSODescriptors[0].SingleLogoutServices = []saml.Endpoint{{
			Binding:          saml.HTTPRedirectBinding,
			Location:         "https://sp.example.com/saml2/slo-request",
			ResponseLocation: "https://sp.example.com/saml2/slo-response",
		}}
		test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
			GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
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
	requestStageLogoutStatus(t, func(r *saml.LogoutRequest) { r.Version = "3.0" }, saml.StatusVersionMismatch, saml.StatusRequestVersionTooHigh)
}

func TestServeSLOVersionTooLow(t *testing.T) {
	requestStageLogoutStatus(t, func(r *saml.LogoutRequest) { r.Version = "1.1" }, saml.StatusVersionMismatch, saml.StatusRequestVersionTooLow)
}

func TestServeSLOExpiredDenied(t *testing.T) {
	requestStageLogoutStatus(t, func(r *saml.LogoutRequest) { r.IssueInstant = saml.RelaxedTime{Time: r.IssueInstant.Add(-time.Hour)} }, saml.StatusRequester, saml.StatusRequestDenied)
}

func TestServeSLOFutureDenied(t *testing.T) {
	requestStageLogoutStatus(t, func(r *saml.LogoutRequest) { r.IssueInstant = saml.RelaxedTime{Time: r.IssueInstant.Add(time.Hour)} }, saml.StatusRequester, saml.StatusRequestDenied)
}

func TestServeSLONotOnOrAfterDenied(t *testing.T) {
	for name, offset := range map[string]time.Duration{"past": -time.Hour, "skew ago": -timeutil.DefaultMaxClockSkew} {
		t.Run(name, func(t *testing.T) {
			requestStageLogoutStatus(t, func(r *saml.LogoutRequest) {
				notOnOrAfter := testNow().Add(offset)
				r.NotOnOrAfter = &saml.RelaxedTime{Time: notOnOrAfter}
			}, saml.StatusRequester, saml.StatusRequestDenied)
		})
	}
}

func TestServeSLONotOnOrAfterAllowsClockSkew(t *testing.T) {
	for name, offset := range map[string]time.Duration{"now": 0, "within skew": -timeutil.DefaultMaxClockSkew + time.Second} {
		t.Run(name, func(t *testing.T) {
			test, provider := logoutTestIDP(t)
			r, _ := redirectLogoutRequest(t, &test.SP, func(r *saml.LogoutRequest) {
				notOnOrAfter := testNow().Add(offset)
				r.NotOnOrAfter = &saml.RelaxedTime{Time: notOnOrAfter}
			})
			_, response := redirectedLogoutResponse(t, serveSLO(test, r))
			assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
			assert.Equal(t, provider.terminated, provider.sessions)
		})
	}
}

func TestServeSLOWrongDestinationDenied(t *testing.T) {
	requestStageLogoutStatus(t, func(r *saml.LogoutRequest) { r.Destination = "https://idp.example.com/saml/sso" }, saml.StatusRequester, saml.StatusRequestDenied)
}

func TestServeSLONoSLOEndpointStays400(t *testing.T) {
	test, provider := logoutTestIDP(t)
	spConfig(&test.SP).LogoutBindings = nil
	r, _ := redirectLogoutRequest(t, &test.SP, func(r *saml.LogoutRequest) { r.Version = "3.0" })
	assert.Equal(t, serveSLO(test, r).Code, http.StatusBadRequest)
	assert.Len(t, provider.terminated, 0)
}

func TestServeSLORejectsInvalidRequests(t *testing.T) {
	for name, mutate := range map[string]func(*saml.LogoutRequest){
		"no destination": func(r *saml.LogoutRequest) { r.Destination = "" },
		"invalid id":     func(r *saml.LogoutRequest) { r.ID = "a b" },
		"no issuer":      func(r *saml.LogoutRequest) { r.Issuer = nil },
		"unknown issuer": func(r *saml.LogoutRequest) { r.Issuer.Value = "https://other.example.com/metadata" },
		"issuer of another format": func(r *saml.LogoutRequest) {
			r.Issuer.Format = string(saml.UnspecifiedNameIDFormat)
		},
		"no name id":    func(r *saml.LogoutRequest) { r.NameID = nil },
		"empty name id": func(r *saml.LogoutRequest) { r.NameID.Value = "" },
		"oversized":     func(r *saml.LogoutRequest) { r.NameID.Value = strings.Repeat("a", samlcore.MaxAuthnRequestSize) },
	} {
		t.Run(name, func(t *testing.T) {
			for binding, request := range map[string]func(*testing.T, *Provider, func(*saml.LogoutRequest)) (*http.Request, string){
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

func TestServeSLOTerminatesEverySession(t *testing.T) {
	test, provider := logoutTestIDP(t)
	provider.sessions = []*saml.Session{{ID: "session-one", NameID: "alice"}, {ID: "session-two", NameID: "alice"}}
	r, id := redirectLogoutRequest(t, &test.SP, nil)
	location, response := redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.NoError(t, test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	assert.Equal(t, provider.terminated, provider.sessions)
}

func TestServeSLONoSessionIsSuccess(t *testing.T) {
	test, provider := logoutTestIDP(t)
	provider.sessions = nil
	r, id := redirectLogoutRequest(t, &test.SP, nil)
	location, response := redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.NoError(t, test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	assert.Len(t, provider.lookups, 1)
	assert.Len(t, provider.terminated, 0)
}

func TestServeSLOLookupFailure(t *testing.T) {
	test, provider := logoutTestIDP(t)
	provider.lookupError = errors.New("storage unavailable")
	r, _ := redirectLogoutRequest(t, &test.SP, nil)
	_, response := redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	assert.Len(t, provider.terminated, 0)
}

func TestServeSLOWithASeparateSessionProvider(t *testing.T) {
	test, provider := logoutTestIDP(t)
	test.Config().SessionProvider = &mockSessionProvider{}

	r, _ := redirectLogoutRequest(t, &test.SP, nil)
	_, response := redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, saml.StatusSuccess, response.Status.StatusCode.Value)
	assert.Len(t, provider.terminated, 1)

	test.Config().SessionProvider, test.Store().LogoutSessionProvider = provider, nil

	r, _ = redirectLogoutRequest(t, &test.SP, nil)
	_, response = redirectedLogoutResponse(t, serveSLO(test, r))
	assert.Equal(t, saml.StatusResponder, response.Status.StatusCode.Value)
	assert.Len(t, provider.terminated, 1)
}

func TestServeSLOReportsTerminationFailure(t *testing.T) {
	t.Run("not supported", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		useSessionProvider(&test.IDP, &mockSessionProvider{})
		r, id := redirectLogoutRequest(t, &test.SP, nil)
		location, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.InResponseTo, id)
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)

		err := test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id})
		assert.ErrorContains(t, privateError(err), "status code")
	})

	t.Run("error", func(t *testing.T) {
		test, provider := logoutTestIDP(t)
		provider.err = errors.New("alice has no session")
		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		_, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusResponder)
		assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	})

	t.Run("partial", func(t *testing.T) {
		test, provider := logoutTestIDP(t)
		provider.err = saml.ErrPartialLogout
		r, id := redirectLogoutRequest(t, &test.SP, nil)
		location, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
		require.NotNil(t, response.Status.StatusCode.StatusCode)
		assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusPartialLogout)
		assert.ErrorIs(t, test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}), saml.ErrPartialLogout)
	})
}

func TestServeSLOSignsWithECDSA(t *testing.T) {
	test, _ := logoutTestIDP(t)
	key, certificate := ecdsaIdentityProviderKey(t, test)
	test.Config().SigningKeys[0].Signer, test.Config().SigningKeys[0].Certificate = key, certificate
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	for binding, request := range map[string]func(*testing.T, *Provider, func(*saml.LogoutRequest)) (*http.Request, string){
		"redirect": redirectLogoutRequest,
		"post":     postLogoutRequest,
	} {
		t.Run(binding, func(t *testing.T) {
			spConfig(&test.SP).LogoutBindings = []string{saml.HTTPRedirectBinding}
			if binding == "post" {
				spConfig(&test.SP).LogoutBindings = []string{saml.HTTPPostBinding}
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
	assert.Equal(t, services, []saml.Endpoint{
		{Binding: saml.HTTPRedirectBinding, Location: logoutTestSLOURL},
		{Binding: saml.HTTPPostBinding, Location: logoutTestSLOURL},
		{Binding: saml.HTTPPostSimpleSignBinding, Location: logoutTestSLOURL},
	})

	r, _ := redirectLogoutRequest(t, &test.SP, nil)
	w := httptest.NewRecorder()
	test.IDP.Handler(context.Background()).ServeHTTP(w, r)
	assert.Equal(t, w.Code, http.StatusFound)
	assert.Len(t, provider.terminated, 1)
}

type logoutSessionProvider struct {
	mockSessionProvider
	sessions    []*saml.Session
	lookups     []*samlidp.LogoutRequest
	terminated  []*saml.Session
	lookupError error
	err         error
}

func (p *logoutSessionProvider) GetLogoutSessions(_ context.Context, _ *http.Request, req *samlidp.LogoutRequest) ([]*saml.Session, error) {
	p.lookups = append(p.lookups, req)

	return p.sessions, p.lookupError
}

func (p *logoutSessionProvider) TerminateSession(_ context.Context, w http.ResponseWriter, _ *http.Request, session *saml.Session) error {
	p.terminated = append(p.terminated, session)

	http.SetCookie(w, &http.Cookie{Name: "session", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})

	return p.err
}

func logoutTestIDP(t *testing.T) (*IdentityProviderTest, *logoutSessionProvider) {
	t.Helper()
	test := signatureTestIDP(t)
	test.Config().LogoutURL = mustParseURL(logoutTestSLOURL)
	spConfig(&test.SP).SloURL = mustParseURL("https://sp.example.com/saml2/slo")
	spConfig(&test.SP).LogoutBindings = []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding}
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	provider := &logoutSessionProvider{sessions: []*saml.Session{{ID: "session-one", NameID: "alice", Index: "index-one"}}}
	useSessionProvider(&test.IDP, provider)

	return test, provider
}

func serveSLO(test *IdentityProviderTest, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	test.IDP.ServeSLO(w, r)

	return w
}

func redirectLogoutRequest(t *testing.T, sp *Provider, mutate func(*saml.LogoutRequest)) (*http.Request, string) {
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

func postLogoutRequest(t *testing.T, sp *Provider, mutate func(*saml.LogoutRequest)) (*http.Request, string) {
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

func redirectedLogoutResponse(t *testing.T, w *httptest.ResponseRecorder) (*url.URL, saml.LogoutResponse) {
	t.Helper()
	require.Equal(t, w.Code, http.StatusFound, "body: %s", w.Body.String())
	location, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	compressed, err := base64.StdEncoding.DecodeString(location.Query().Get("SAMLResponse"))
	require.NoError(t, err)
	buf, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	require.NoError(t, err)

	var response saml.LogoutResponse
	require.NoError(t, xml.Unmarshal(buf, &response))

	return location, response
}

func postedLogoutResponse(t *testing.T, w *httptest.ResponseRecorder) (string, string, saml.LogoutResponse) { //nolint:unparam // The helper is as it is in the tests of package samlidp, which use all of it.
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

	var response saml.LogoutResponse
	require.NoError(t, xml.Unmarshal(buf, &response))

	return encoded, field("RelayState"), response
}

func requestStageLogoutStatus(t *testing.T, mutate func(*saml.LogoutRequest), top, second string) {
	t.Helper()

	for binding, request := range map[string]func(*testing.T, *Provider, func(*saml.LogoutRequest)) (*http.Request, string){
		"redirect": redirectLogoutRequest,
		"post":     postLogoutRequest,
	} {
		t.Run(binding, func(t *testing.T) {
			test, provider := logoutTestIDP(t)
			r, id := request(t, &test.SP, mutate)
			w := serveSLO(test, r)

			var response saml.LogoutResponse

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
