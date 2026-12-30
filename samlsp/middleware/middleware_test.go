// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/testsaml"
	"authelia.com/provider/saml/testsaml/verified"
)

func TestMiddlewareCanProduceMetadata(t *testing.T) {
	test := NewMiddlewareTest(t)
	req, _ := http.NewRequest("GET", "/saml2/metadata", nil)

	resp := httptest.NewRecorder()
	test.Middleware.ServeHTTP(resp, req)
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, "application/samlmetadata+xml",
		resp.Header().Get("Content-type"))
	golden.Assert(t, resp.Body.String(), "expected_middleware_metadata.xml")
}

func TestMiddlewareFourOhFour(t *testing.T) {
	test := NewMiddlewareTest(t)
	req, _ := http.NewRequest("GET", "/this/is/not/a/supported/uri", nil)

	resp := httptest.NewRecorder()
	test.Middleware.ServeHTTP(resp, req)
	assert.Equal(t, http.StatusNotFound, resp.Code)
	respBuf, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "404 page not found\n", string(respBuf))
}

func TestMiddlewareRequireAccountNoCreds(t *testing.T) {
	test := NewMiddlewareTest(t)
	test.Middleware.ServiceProvider.Config.(*samlsp.Config).AcsURL.Scheme = "http"

	handler := test.Middleware.RequireAccount(
		http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			panic("not reached")
		}))

	req, _ := http.NewRequest("GET", "/frob", nil)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusFound, resp.Code)
	assert.Equal(t, "saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6="+
		test.makeTrackedRequest("id-00020406080a0c0e10121416181a1c1e20222426")+"; Path=/saml2/acs; Max-Age=600; HttpOnly",
		resp.Header().Get("Set-Cookie"))

	redirectURL, err := url.Parse(resp.Header().Get("Location"))
	assert.NoError(t, err)
	decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
	assert.NoError(t, err)
	golden.Assert(t, string(decodedRequest), "expected_authn_request.xml")
}

func TestMiddlewareRequireAccountNoCredsSecure(t *testing.T) {
	test := NewMiddlewareTest(t)

	handler := test.Middleware.RequireAccount(
		http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			panic("not reached")
		}))

	req, _ := http.NewRequest("GET", "/frob", nil)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusFound, resp.Code)
	assert.Equal(t, "saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6="+test.makeTrackedRequest("id-00020406080a0c0e10121416181a1c1e20222426")+"; Path=/saml2/acs; Max-Age=600; HttpOnly; Secure; SameSite=None",
		resp.Header().Get("Set-Cookie"))

	redirectURL, err := url.Parse(resp.Header().Get("Location"))
	assert.NoError(t, err)
	decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
	assert.NoError(t, err)
	golden.Assert(t, string(decodedRequest), "expected_authn_request_secure.xml")
}

func TestMiddlewareRequireAccountNoCredsPostBinding(t *testing.T) {
	test := NewMiddlewareTest(t)
	test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata.IDPSSODescriptors[0].SingleSignOnServices = test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata.IDPSSODescriptors[0].SingleSignOnServices[1:2]
	assert.Equal(t, "",
		test.Middleware.ServiceProvider.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))

	handler := test.Middleware.RequireAccount(
		http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			panic("not reached")
		}))

	req, _ := http.NewRequest("GET", "/frob", nil)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, "saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6="+test.makeTrackedRequest("id-00020406080a0c0e10121416181a1c1e20222426")+"; Path=/saml2/acs; Max-Age=600; HttpOnly; Secure; SameSite=None",
		resp.Header().Get("Set-Cookie"))

	golden.Assert(t, resp.Body.String(), "expected_post_binding_response.html")

	scriptContent := "document.getElementById('SAMLSubmitButton').style.visibility=\"hidden\";document.getElementById('SAMLRequestForm').submit();"
	scriptSum := sha256.Sum256([]byte(scriptContent))
	scriptHash := base64.StdEncoding.EncodeToString(scriptSum[:])
	assert.Equal(t, "default-src 'none'; script-src 'sha256-"+scriptHash+"'",
		resp.Header().Get("Content-Security-Policy"))

	assert.Equal(t, "strict-origin", resp.Header().Get("Referrer-Policy"))
	assert.Equal(t, "text/html", resp.Header().Get("Content-type"))
}

func TestMiddlewareStartsTheAuthFlowOnSimpleSign(t *testing.T) {
	testCases := []struct {
		name         string
		haveBinding  string
		haveServices []string
		haveMethod   string
		expected     bool
	}{
		{"Chosen", saml.HTTPPostSimpleSignBinding, []string{saml.HTTPRedirectBinding, saml.HTTPPostSimpleSignBinding}, dsig.RSASHA256SignatureMethod, true},
		{"TheOnlyOne", "", []string{saml.HTTPPostSimpleSignBinding}, dsig.RSASHA256SignatureMethod, true},
		{"TheOnlyOneUnsigned", "", []string{saml.HTTPPostSimpleSignBinding}, "", false},
		{"HTTPPOSTIsPreferred", "", []string{saml.HTTPPostSimpleSignBinding, saml.HTTPPostBinding}, dsig.RSASHA256SignatureMethod, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			test.Middleware.Binding = tc.haveBinding
			test.Middleware.ServiceProvider.Config.(*samlsp.Config).SignatureMethod = tc.haveMethod
			test.Middleware.ServiceProvider.Config.(*samlsp.Config).SendUnsignedAuthnRequests = tc.haveMethod == ""
			test.Middleware.ServiceProvider.Config.(*samlsp.Config).ScriptNonce = func(*http.Request) string { return "nonce" }

			services := make([]saml.Endpoint, 0, len(tc.haveServices))
			for _, binding := range tc.haveServices {
				services = append(services, saml.Endpoint{Binding: binding, Location: "https://idp.example.com/sso"})
			}

			test.Middleware.ServiceProvider.Store.(*samlsp.Store).IDPMetadata.IDPSSODescriptors[0].SingleSignOnServices = services

			w := httptest.NewRecorder()
			test.Middleware.HandleStartAuthFlow(w, httptest.NewRequest(http.MethodGet, "/frob", nil))
			require.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, requestFormPolicy, w.Header().Get("Content-Security-Policy"))
			assert.Equal(t, "no-cache, no-store", w.Header().Get("Cache-Control"))
			assert.Contains(t, w.Body.String(), `<script type="text/javascript" nonce="nonce">document.getElementById('SAMLSubmitButton').style.visibility="hidden";document.getElementById('SAMLRequestForm').submit();</script>`)

			fields := hiddenFields(w.Body.String())
			assert.NotEmpty(t, fields["SAMLRequest"])
			assert.NotEmpty(t, fields["RelayState"])

			if !tc.expected {
				assert.NotContains(t, fields, "Signature")
				assert.NotContains(t, fields, "SigAlg")

				return
			}

			assert.NotEmpty(t, fields["Signature"])
			assert.Equal(t, dsig.RSASHA256SignatureMethod, fields["SigAlg"])
		})
	}
}

func TestMiddlewareRequireAccountCreds(t *testing.T) {
	test := NewMiddlewareTest(t)
	handler := test.Middleware.RequireAccount(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			genericSession := SessionFromContext(r.Context())
			jwtSession := genericSession.(JWTSessionClaims)
			assert.Equal(t, "555-5555", jwtSession.Attributes.Get("telephoneNumber"))
			assert.Equal(t, "And I", jwtSession.Attributes.Get("sn"))
			assert.Equal(t, "urn:mace:dir:entitlement:common-lib-terms", jwtSession.Attributes.Get("eduPersonEntitlement"))
			assert.Equal(t, "8F+M9ovyaYNwCId0pVkVsnZYRDo=", jwtSession.Attributes.Get("eduPersonTargetedID"))
			assert.Equal(t, "Me Myself", jwtSession.Attributes.Get("givenName"))
			assert.Equal(t, "Me Myself And I", jwtSession.Attributes.Get("cn"))
			assert.Equal(t, "myself", jwtSession.Attributes.Get("uid"))
			assert.Equal(t, "myself@testshib.org", jwtSession.Attributes.Get("eduPersonPrincipalName"))
			assert.Equal(t, []string{"Member@testshib.org", "Staff@testshib.org"}, jwtSession.Attributes["eduPersonScopedAffiliation"])
			assert.Equal(t, []string{"Member", "Staff"}, jwtSession.Attributes["eduPersonAffiliation"])
			w.WriteHeader(http.StatusTeapot)
		}))

	req, _ := http.NewRequest("GET", "/frob", nil)
	req.Header.Set("Cookie", ""+
		"ttt="+test.expectedSessionCookie+"; "+
		"Path=/; Max-Age=7200")

	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusTeapot, resp.Code)
}

func TestMiddlewareRequireAccountBadCreds(t *testing.T) {
	test := NewMiddlewareTest(t)
	handler := test.Middleware.RequireAccount(
		http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			panic("not reached")
		}))

	req, _ := http.NewRequest("GET", "/frob", nil)
	req.Header.Set("Cookie", ""+
		"ttt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.yejJbiI6Ik1lIE15c2VsZiBBbmQgSSIsImVkdVBlcnNvbkFmZmlsaWF0aW9uIjoiU3RhZmYiLCJlZHVQZXJzb25FbnRpdGxlbWVudCI6InVybjptYWNlOmRpcjplbnRpdGxlbWVudDpjb21tb24tbGliLXRlcm1zIiwiZWR1UGVyc29uUHJpbmNpcGFsTmFtZSI6Im15c2VsZkB0ZXN0c2hpYi5vcmciLCJlZHVQZXJzb25TY29wZWRBZmZpbGlhdGlvbiI6IlN0YWZmQHRlc3RzaGliLm9yZyIsImVkdVBlcnNvblRhcmdldGVkSUQiOiIiLCJleHAiOjE0NDg5Mzg2MjksImdpdmVuTmFtZSI6Ik1lIE15c2VsZiIsInNuIjoiQW5kIEkiLCJ0ZWxlcGhvbmVOdW1iZXIiOiI1NTUtNTU1NSIsInVpZCI6Im15c2VsZiJ9.SqeTkbGG35oFj_9H-d9oVdV-Hb7Vqam6LvZLcmia7FY; "+
		"Path=/; Max-Age=7200; Secure")

	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusFound, resp.Code)

	assert.Equal(t, "saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6="+test.makeTrackedRequest("id-00020406080a0c0e10121416181a1c1e20222426")+"; Path=/saml2/acs; Max-Age=600; HttpOnly; Secure; SameSite=None",
		resp.Header().Get("Set-Cookie"))

	redirectURL, err := url.Parse(resp.Header().Get("Location"))
	assert.NoError(t, err)
	decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
	assert.NoError(t, err)
	golden.Assert(t, string(decodedRequest), "expected_authn_request_secure.xml")
}

func TestMiddlewareRequireAccountExpiredCreds(t *testing.T) {
	test := NewMiddlewareTest(t)
	setTestNow(t, time.Date(2115, time.December, 1, 1, 31, 21, 0, time.UTC))

	handler := test.Middleware.RequireAccount(
		http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			panic("not reached")
		}))

	req, _ := http.NewRequest("GET", "/frob", nil)
	req.Header.Set("Cookie", ""+
		"ttt="+test.expectedSessionCookie+"; "+
		"Path=/; Max-Age=7200")

	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusFound, resp.Code)
	assert.Equal(t, "saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6="+test.makeTrackedRequest("id-00020406080a0c0e10121416181a1c1e20222426")+"; Path=/saml2/acs; Max-Age=600; HttpOnly; Secure; SameSite=None",
		resp.Header().Get("Set-Cookie"))

	redirectURL, err := url.Parse(resp.Header().Get("Location"))
	assert.NoError(t, err)
	decodedRequest, err := testsaml.ParseRedirectRequest(redirectURL)
	assert.NoError(t, err)
	golden.Assert(t, strings.Replace(string(decodedRequest), `IssueInstant="2115-12-01T01:31:21Z"`, `IssueInstant="2015-12-01T01:57:09.123Z"`, 1), "expected_authn_request_secure.xml")
}

func TestMiddlewareRequireAccountRefusesARequestToTheACS(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{name: "Path", have: "https://15661444.ngrok.io/saml2/acs"},
		{name: "EscapedPath", have: "https://15661444.ngrok.io/saml2%2Facs"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)

			mux := http.NewServeMux()
			mux.Handle("/", test.Middleware.RequireAccount(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic("not reached")
			})))

			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, tc.have, nil))
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.Empty(t, w.Header().Get("Location"))
			assert.Empty(t, w.Result().Cookies())
			assert.NotContains(t, w.Body.String(), "RequireAccount")
		})
	}
}

func TestMiddlewareRequireAttribute(t *testing.T) {
	test := NewMiddlewareTest(t)
	handler := test.Middleware.RequireAccount(
		RequireAttribute("eduPersonAffiliation", "Staff")(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTeapot)
			})))

	req, _ := http.NewRequest("GET", "/frob", nil)
	req.Header.Set("Cookie", ""+
		"ttt="+test.expectedSessionCookie+"; "+
		"Path=/; Max-Age=7200")

	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusTeapot, resp.Code)
}

func TestMiddlewareRequireAttributeWrongValue(t *testing.T) {
	test := NewMiddlewareTest(t)
	handler := test.Middleware.RequireAccount(
		RequireAttribute("eduPersonAffiliation", "DomainAdmins")(
			http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				panic("not reached")
			})))

	req, _ := http.NewRequest("GET", "/frob", nil)
	req.Header.Set("Cookie", ""+
		"ttt="+test.expectedSessionCookie+"; "+
		"Path=/; Max-Age=7200")

	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusForbidden, resp.Code)
}

func TestMiddlewareRequireAttributeNotPresent(t *testing.T) {
	test := NewMiddlewareTest(t)
	handler := test.Middleware.RequireAccount(
		RequireAttribute("valueThatDoesntExist", "doesntMatter")(
			http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				panic("not reached")
			})))

	req, _ := http.NewRequest("GET", "/frob", nil)
	req.Header.Set("Cookie", ""+
		"ttt="+test.expectedSessionCookie+"; "+
		"Path=/; Max-Age=7200")

	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusForbidden, resp.Code)
}

func TestMiddlewareRequireAttributeMissingAccount(t *testing.T) {
	test := NewMiddlewareTest(t)
	handler := RequireAttribute("eduPersonAffiliation", "DomainAdmins")(
		http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			panic("not reached")
		}))

	req, _ := http.NewRequest("GET", "/frob", nil)
	req.Header.Set("Cookie", ""+
		"ttt="+test.expectedSessionCookie+"; "+
		"Path=/; Max-Age=7200")

	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusForbidden, resp.Code)
}

func TestMiddlewareCanParseResponse(t *testing.T) {
	test := NewMiddlewareTest(t)
	v := &url.Values{}
	v.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	v.Set("RelayState", "KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6")
	req, _ := http.NewRequest("POST", "/saml2/acs", bytes.NewReader([]byte(v.Encode())))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", ""+
		"saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6="+test.makeTrackedRequest("id-9e61753d64e928af5a7a341a97f420c9"))

	resp := httptest.NewRecorder()
	test.Middleware.ServeHTTP(resp, req)
	assert.Equal(t, http.StatusFound, resp.Code)

	assert.Equal(t, "/frob", resp.Header().Get("Location"))
	assert.Equal(t, []string{
		"saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6=; Path=/saml2/acs; Expires=Thu, 01 Jan 1970 00:00:01 GMT; HttpOnly; Secure; SameSite=None",
		"ttt=" + test.expectedSessionCookie + "; " +
			"Path=/; Max-Age=7200; HttpOnly; Secure",
	},
		resp.Header()["Set-Cookie"])
}

func TestMiddlewareRedirectAfterLogin(t *testing.T) {
	const index = "KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6"

	testCases := []struct {
		name                  string
		haveAllowIDPInitiated bool
		haveTrackedURI        string
		haveBodyRelayState    string
		haveQueryRelayState   string
		expected              string
	}{
		{name: "TrackedPath", haveTrackedURI: "/frob", haveBodyRelayState: index, expected: "/frob"},
		{name: "TrackedPathWithQuery", haveTrackedURI: "/frob?a=b", haveBodyRelayState: index, expected: "/frob?a=b"},
		{name: "TrackedProtocolRelative", haveTrackedURI: "//evil.example/pwn", haveBodyRelayState: index, expected: "/"},
		{name: "TrackedBackslash", haveTrackedURI: "/\\evil.example/pwn", haveBodyRelayState: index, expected: "/"},
		{name: "TrackedAbsolute", haveTrackedURI: "https://evil.example/pwn", haveBodyRelayState: index, expected: "/"},
		{name: "TrackedAbsoluteSameOrigin", haveTrackedURI: "https://15661444.ngrok.io/frob", haveBodyRelayState: index, expected: "https://15661444.ngrok.io/frob"},
		{name: "IDPInitiatedPath", haveAllowIDPInitiated: true, haveTrackedURI: "/frob", haveBodyRelayState: "/app", expected: "/app"},
		{name: "IDPInitiatedAbsoluteSameOrigin", haveAllowIDPInitiated: true, haveTrackedURI: "/frob", haveBodyRelayState: "https://15661444.ngrok.io/app", expected: "https://15661444.ngrok.io/app"},
		{name: "IDPInitiatedAbsolute", haveAllowIDPInitiated: true, haveTrackedURI: "/frob", haveBodyRelayState: "https://evil.example/", expected: "/"},
		{name: "IDPInitiatedProtocolRelative", haveAllowIDPInitiated: true, haveTrackedURI: "/frob", haveBodyRelayState: "//evil.example/", expected: "/"},
		{name: "IDPInitiatedTab", haveAllowIDPInitiated: true, haveTrackedURI: "/frob", haveBodyRelayState: "/\t/evil.example/", expected: "/"},
		{name: "IDPInitiatedJavascript", haveAllowIDPInitiated: true, haveTrackedURI: "/frob", haveBodyRelayState: "javascript:alert(1)", expected: "/"},
		{name: "IDPInitiatedBackslashUserinfo", haveAllowIDPInitiated: true, haveTrackedURI: "/frob", haveBodyRelayState: "https://evil.example\\@15661444.ngrok.io/", expected: "/"},
		{name: "IDPInitiatedUserinfo", haveAllowIDPInitiated: true, haveTrackedURI: "/frob", haveBodyRelayState: "https://15661444.ngrok.io@evil.example/", expected: "/"},
		{name: "IDPInitiatedQueryRelayState", haveAllowIDPInitiated: true, haveTrackedURI: "/frob", haveQueryRelayState: "/app", expected: "/"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			test.Middleware.ServiceProvider.Config.(*samlsp.Config).AllowIDPInitiated = tc.haveAllowIDPInitiated

			tracker := test.Middleware.RequestTracker.(CookieRequestTracker)
			tracked, err := tracker.bound(t.Context(), TrackedRequest{
				Index:         index,
				SAMLRequestID: "id-9e61753d64e928af5a7a341a97f420c9",
				URI:           tc.haveTrackedURI,
			})
			require.NoError(t, err)

			token, err := tracker.Codec.Encode(tracked)
			require.NoError(t, err)

			v := &url.Values{}
			v.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))

			if tc.haveBodyRelayState != "" {
				v.Set("RelayState", tc.haveBodyRelayState)
			}

			target := "/saml2/acs"
			if tc.haveQueryRelayState != "" {
				target += "?RelayState=" + url.QueryEscape(tc.haveQueryRelayState)
			}

			req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(v.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Cookie", "saml_"+index+"="+token)

			resp := httptest.NewRecorder()
			test.Middleware.ServeHTTP(resp, req)
			assert.Equal(t, http.StatusFound, resp.Code)
			assert.Equal(t, tc.expected, resp.Header().Get("Location"))
		})
	}
}

func TestDefaultSessionProviderCookieDomain(t *testing.T) {
	testCases := []struct {
		name       string
		haveURL    string
		haveDomain string
		expected   string
	}{
		{name: "Host", haveURL: "https://app.example.com/"},
		{name: "HostWithPort", haveURL: "https://app.example.com:8443/"},
		{name: "IPv4", haveURL: "https://127.0.0.1:54321"},
		{name: "IPv6", haveURL: "https://[::1]:54321"},
		{name: "Shared", haveURL: "https://app.example.com/", haveDomain: "example.com", expected: "example.com"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewMiddlewareTest(t)
			sp := DefaultSessionProvider(Options{Clock: testClock{}, URL: mustParseURL(tc.haveURL), Key: test.JWTKey, CookieDomain: tc.haveDomain}, nil)

			r := httptest.NewRequest(http.MethodGet, tc.haveURL, nil)
			w := httptest.NewRecorder()
			require.NoError(t, sp.CreateSession(w, r, verified.NewAssertion(&saml.Assertion{})))
			require.Len(t, w.Result().Cookies(), 1)
			assert.Equal(t, tc.expected, w.Result().Cookies()[0].Domain)

			r.AddCookie(w.Result().Cookies()[0])

			w = httptest.NewRecorder()
			require.NoError(t, sp.DeleteSession(w, r))
			require.Len(t, w.Result().Cookies(), 1)
			assert.Equal(t, tc.expected, w.Result().Cookies()[0].Domain)
		})
	}
}

func TestMiddlewareRejectsInvalidRelayState(t *testing.T) {
	test := NewMiddlewareTest(t)

	test.Middleware.OnError = func(w http.ResponseWriter, _ *http.Request, err error) {
		assert.EqualError(t, err, http.ErrNoCookie.Error())
		http.Error(w, "forbidden", http.StatusTeapot)
	}

	v := &url.Values{}
	v.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	v.Set("RelayState", "ICIkJigqLC4wMjQ2ODo8PkBCREZISkxOUFJUVlhaXF5gYmRmaGpsbnBy")
	req, _ := http.NewRequest("POST", "/saml2/acs", bytes.NewReader([]byte(v.Encode())))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", ""+
		"saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6="+test.makeTrackedRequest("id-9e61753d64e928af5a7a341a97f420c9"))

	resp := httptest.NewRecorder()
	test.Middleware.ServeHTTP(resp, req)
	assert.Equal(t, http.StatusTeapot, resp.Code)
	assert.Equal(t, "", resp.Header().Get("Location"))
	assert.Equal(t, "", resp.Header().Get("Set-Cookie"))
}

func TestMiddlewareRejectsInvalidCookie(t *testing.T) {
	test := NewMiddlewareTest(t)

	test.Middleware.OnError = func(w http.ResponseWriter, _ *http.Request, err error) {
		assert.EqualError(t, err, "Authentication failed")
		http.Error(w, "forbidden", http.StatusTeapot)
	}

	v := &url.Values{}
	v.Set("SAMLResponse", base64.StdEncoding.EncodeToString(test.SamlResponse))
	v.Set("RelayState", "KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6")
	req, _ := http.NewRequest("POST", "/saml2/acs", bytes.NewReader([]byte(v.Encode())))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", ""+
		"saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6="+test.makeTrackedRequest("wrong"))

	resp := httptest.NewRecorder()
	test.Middleware.ServeHTTP(resp, req)
	assert.Equal(t, http.StatusTeapot, resp.Code)
	assert.Equal(t, "", resp.Header().Get("Location"))
	assert.Equal(t, "", resp.Header().Get("Set-Cookie"))
}

func TestMiddlewareHandlesInvalidResponse(t *testing.T) {
	test := NewMiddlewareTest(t)
	v := &url.Values{}
	v.Set("SAMLResponse", "this is not a valid saml response")
	v.Set("RelayState", "KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6")

	req, _ := http.NewRequest("POST", "/saml2/acs", bytes.NewReader([]byte(v.Encode())))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", ""+
		"saml_KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6="+test.makeTrackedRequest("wrong"))

	resp := httptest.NewRecorder()
	test.Middleware.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusForbidden, resp.Code)
	respBody, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "Forbidden\n", string(respBody))
	assert.Equal(t, "", resp.Header().Get("Location"))
	assert.Equal(t, "", resp.Header().Get("Set-Cookie"))
}

type MiddlewareTest struct {
	AuthnRequest          []byte
	SamlResponse          []byte
	Key                   *rsa.PrivateKey
	JWTKey                *rsa.PrivateKey
	Certificate           *x509.Certificate
	IDPMetadata           []byte
	Middleware            *Middleware
	expectedSessionCookie string
}

type testRandomReader struct {
	Next byte
}

func (tr *testRandomReader) Read(p []byte) (n int, err error) {
	for i := range p {
		p[i] = tr.Next
		tr.Next += 2
	}

	return len(p), nil
}

func NewMiddlewareTest(t *testing.T) *MiddlewareTest {
	test := MiddlewareTest{}

	setTestNow(t, time.Date(2015, time.December, 1, 1, 57, 9, 123456789, time.UTC))

	saml.RandReader = &testRandomReader{}

	test.AuthnRequest = golden.Get(t, "authn_request.url")
	test.Key = mustParsePrivateKey(golden.Get(t, "key.pem")).(*rsa.PrivateKey)
	test.JWTKey = mustParsePrivateKey(golden.Get(t, "jwt_key.pem")).(*rsa.PrivateKey)
	test.Certificate = mustParseCertificate(golden.Get(t, "cert.pem"))
	test.SamlResponse = withGCMEncryptedAssertion(t, golden.Get(t, "saml_response.xml"), test.Key, test.Certificate)
	test.IDPMetadata = golden.Get(t, "idp_metadata.xml")

	var metadata saml.EntityDescriptor
	if err := xml.Unmarshal(test.IDPMetadata, &metadata); err != nil {
		panic(err)
	}

	opts := Options{
		URL:         mustParseURL("https://15661444.ngrok.io/"),
		Key:         test.Key,
		Certificate: test.Certificate,
		IDPMetadata: &metadata,
		Clock:       testClock{},
	}

	var err error

	test.Middleware, err = New(opts)
	if err != nil {
		panic(err)
	}

	requestTracker := test.Middleware.RequestTracker.(CookieRequestTracker)
	requestTrackerCodec := requestTracker.Codec.(JWTTrackedRequestCodec)
	requestTrackerCodec.Key = test.JWTKey
	requestTracker.Codec = requestTrackerCodec
	test.Middleware.RequestTracker = requestTracker

	sessionProvider := DefaultSessionProvider(opts, &test.Middleware.ServiceProvider)
	sessionProvider.Name = "ttt"
	sessionProvider.MaxAge = 7200 * time.Second

	sessionCodec := sessionProvider.Codec.(JWTSessionCodec)
	sessionCodec.MaxAge = 7200 * time.Second
	sessionCodec.Key = test.JWTKey
	sessionProvider.Codec = sessionCodec

	test.Middleware.Session = sessionProvider

	test.Middleware.ServiceProvider.Config.(*samlsp.Config).MetadataURL.Path = "/saml2/metadata"
	test.Middleware.ServiceProvider.Config.(*samlsp.Config).AcsURL.Path = "/saml2/acs"
	test.Middleware.ServiceProvider.Config.(*samlsp.Config).SloURL.Path = "/saml2/slo"

	var tc JWTSessionClaims
	if err := json.Unmarshal(golden.Get(t, "token.json"), &tc); err != nil {
		panic(err)
	}

	test.expectedSessionCookie, err = sessionProvider.Codec.Encode(tc)
	if err != nil {
		panic(err)
	}

	return &test
}

func (test *MiddlewareTest) makeTrackedRequest(id string) string {
	tracker := test.Middleware.RequestTracker.(CookieRequestTracker)

	tracked, err := tracker.bound(context.Background(), TrackedRequest{
		Index:         "KCosLjAyNDY4Ojw-QEJERkhKTE5QUlRWWFpcXmBiZGZoamxucHJ0dnh6",
		SAMLRequestID: id,
		URI:           "/frob",
	})
	if err != nil {
		panic(err)
	}

	token, err := tracker.Codec.Encode(tracked)
	if err != nil {
		panic(err)
	}

	return token
}
