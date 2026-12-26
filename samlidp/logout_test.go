// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/xml"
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
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlsp"
)

func TestServeSLORedirect(t *testing.T) {
	test, provider := logoutTestIDP(t)
	r, id := redirectLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) {
		request.SessionIndexes = []saml.SessionIndex{{Value: "one"}, {Value: "two"}}
	})
	w := serveSLO(test, r)

	location, response := redirectedLogoutResponse(t, w)
	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, spConfig(&test.SP).SloURL.String())
	assert.Equal(t, location.Query().Get("RelayState"), "relay")
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.True(t, response.Signature == nil, "the signature is in the query")
	assert.NoError(t, test.SP.ValidateLogoutResponseRedirect(context.Background(), location, []string{id}))
	assert.True(t, strings.Contains(w.Header().Get("Set-Cookie"), "session="))

	require.Len(t, provider.lookups, 1)
	lookup := provider.lookups[0]
	assert.Equal(t, lookup.Request.NameID.Value, "alice")
	assert.Equal(t, lookup.Request.SessionIndexes, []saml.SessionIndex{{Value: "one"}, {Value: "two"}})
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
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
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

func TestServeSLOUsesSignedContent(t *testing.T) {
	test, provider := logoutTestIDP(t)
	r, id := postLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) {
		request.IssueInstant = saml.RelaxedTime{Time: request.IssueInstant.Add(-time.Hour)}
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
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusRequester)

	if assert.True(t, response.Status.StatusCode.StatusCode != nil) {
		assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusRequestDenied)
	}

	assert.Len(t, provider.terminated, 0)
}

type logoutSessionProvider struct {
	mockSessionProvider
	sessions    []*saml.Session
	lookups     []*LogoutRequest
	terminated  []*saml.Session
	lookupError error
	err         error
}

func (p *logoutSessionProvider) GetLogoutSessions(_ context.Context, _ *http.Request, req *LogoutRequest) ([]*saml.Session, error) {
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

func redirectLogoutRequest(t *testing.T, sp *samlsp.Provider, mutate func(*saml.LogoutRequest)) (*http.Request, string) {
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

func postLogoutRequest(t *testing.T, sp *samlsp.Provider, mutate func(*saml.LogoutRequest)) (*http.Request, string) {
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

func postedLogoutResponse(t *testing.T, w *httptest.ResponseRecorder) (string, string, saml.LogoutResponse) {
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
