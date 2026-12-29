// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package interop

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
	"authelia.com/provider/saml/samlsp"
)

func liveServer(t *testing.T, variable string) string {
	t.Helper()

	base := os.Getenv(variable)
	if base == "" {
		t.Skipf("%s isn't set, see testdata/interop/live/README.md", variable)
	}

	return strings.TrimSuffix(base, "/")
}

func liveCapture(t *testing.T, name string, message []byte) {
	t.Helper()

	dir := os.Getenv("SAML_INTEROP_CAPTURE")
	if dir == "" || len(message) == 0 {
		return
	}

	path := filepath.Join(dir, filepath.FromSlash(t.Name()), name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755)) //nolint:gosec // The path is that of whoever runs the test.
	require.NoError(t, os.WriteFile(path, message, 0o600))     //nolint:gosec // The path is that of whoever runs the test.
}

type liveTransport struct {
	handler http.Handler
	network http.RoundTripper
}

func (lt liveTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(r.URL.Hostname(), ".example.com") {
		return lt.network.RoundTrip(r)
	}

	if r.Body == nil {
		r.Body = http.NoBody
	}

	w := httptest.NewRecorder()
	lt.handler.ServeHTTP(w, r)

	resp := w.Result()
	resp.Request = r

	return resp, nil
}

func liveNetwork() http.RoundTripper {
	return &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // The server is local.
}

type liveBrowser struct {
	client   *http.Client
	last     *http.Response
	body     string
	response string
}

func newLiveBrowser(handler http.Handler) *liveBrowser {
	jar, _ := cookiejar.New(nil)

	return &liveBrowser{client: &http.Client{Jar: jar, Transport: liveTransport{handler: handler, network: liveNetwork()}}}
}

func (b *liveBrowser) do(t *testing.T, r *http.Request) {
	t.Helper()

	resp, err := b.client.Do(r)
	require.NoError(t, err)

	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	b.last, b.body = resp, string(body)
}

func (b *liveBrowser) get(t *testing.T, target string) {
	t.Helper()

	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	require.NoError(t, err)

	b.do(t, r)
}

func (b *liveBrowser) submit(t *testing.T, action string, values url.Values) {
	t.Helper()

	if b.last != nil {
		target, err := b.last.Request.URL.Parse(action)
		require.NoError(t, err)

		action = target.String()
	}

	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, action, strings.NewReader(values.Encode()))
	require.NoError(t, err)

	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	b.do(t, r)
}

func (b *liveBrowser) where() string {
	text := strings.Join(strings.Fields(liveTags.ReplaceAllString(b.body, " ")), " ")

	return fmt.Sprintf("%d %s: %.400s", b.last.StatusCode, b.last.Request.URL, text)
}

func liveFormFields(page string) (action string, values url.Values) {
	match := liveForm.FindStringSubmatchIndex(page)
	if match == nil {
		return "", nil
	}

	form := page[match[0]:]
	if end := strings.Index(form, "</form>"); end >= 0 {
		form = form[:end]
	}

	values = url.Values{}

	for _, input := range liveInput.FindAllString(form, -1) {
		var name, value string

		for _, attr := range liveAttr.FindAllStringSubmatch(input, -1) {
			if strings.EqualFold(attr[1], "name") {
				name = html.UnescapeString(attr[2] + attr[3])
			} else {
				value = html.UnescapeString(attr[2] + attr[3])
			}
		}

		if name != "" {
			values.Set(name, value)
		}
	}

	return html.UnescapeString(page[match[2]:match[3]]), values
}

func (b *liveBrowser) settle(t *testing.T, authenticate func(b *liveBrowser) bool) {
	t.Helper()

	for range 20 {
		action, values := liveFormFields(b.body)
		if values.Has("SAMLRequest") || values.Has("SAMLResponse") || values.Has("SAMLart") {
			if values.Has("SAMLResponse") {
				b.response = values.Get("SAMLResponse")
			}

			b.submit(t, action, values)

			continue
		}

		if authenticate == nil || !authenticate(b) {
			return
		}
	}

	require.Failf(t, "the browser is lost", "the browser doesn't come to an end: %s", b.where())
}

func liveSigned(t *testing.T, message []byte) []string {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(message))

	signatures := doc.FindElements("//Signature")
	signed := make([]string, 0, len(signatures))

	for _, signature := range signatures {
		signed = append(signed, signature.Parent().Tag)
	}

	return signed
}

func liveUnsigned(target *url.URL) string {
	query := target.Query()
	query.Del("SigAlg")
	query.Del("Signature")
	target.RawQuery = query.Encode()

	return target.String()
}

func liveUnsign(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signed := httptest.NewRecorder()
		handler.ServeHTTP(signed, r)
		maps.Copy(w.Header(), signed.Header())

		if target, err := url.Parse(w.Header().Get("Location")); err == nil && target.Query().Has("SAMLRequest") {
			w.Header().Set("Location", liveUnsigned(target))
		}

		w.WriteHeader(signed.Code)
		_, _ = w.Write(signed.Body.Bytes())
	})
}

func liveError(err error) string {
	var (
		invalid *samlsp.InvalidResponseError
		status  *saml.StatusError
	)

	switch {
	case err == nil:
		return "no error"
	case errors.As(err, &invalid):
		return invalid.PrivateErr.Error()
	case errors.As(err, &status):
		return status.Error() + ": " + status.DebugField
	default:
		return err.Error()
	}
}

type liveSP struct {
	*samlsp.Provider

	t *testing.T

	mu         sync.Mutex
	requestIDs []string
	assertion  *saml.Assertion
	relayState string
	err        error
	message    []byte
	ended      []saml.LogoutRequest
	logoutErr  error
	answered   bool
}

func newLiveSP(t *testing.T, name string, idp *saml.EntityDescriptor) *liveSP {
	t.Helper()

	key, certificate := interopKey(t, "sp-rsa")
	base := "https://" + name + ".example.com"

	return &liveSP{t: t, Provider: &samlsp.Provider{Store: &samlsp.Store{
		IDPMetadata: idp,
	}, Config: &samlsp.Config{
		EntityID:                               base + "/metadata",
		Key:                                    key,
		Certificate:                            certificate,
		MetadataURL:                            mustParseURL(base + "/metadata"),
		AcsURL:                                 mustParseURL(base + "/acs"),
		SloURL:                                 mustParseURL(base + "/slo"),
		LogoutBindings:                         []string{saml.HTTPPostBinding, saml.HTTPRedirectBinding},
		HTTPClient:                             &http.Client{Transport: liveNetwork()},
		AllowInsecureArtifactResolution:        true,
		AllowInsecureIdentityProviderEndpoints: true,
	}}}
}

func (sp *liveSP) config() *samlsp.Config {
	return sp.Config.(*samlsp.Config)
}

func (sp *liveSP) store() *samlsp.Store {
	return sp.Store.(*samlsp.Store)
}

func (sp *liveSP) metadata() []byte {
	metadata, err := xml.Marshal(sp.Metadata(context.Background()))
	require.NoError(sp.t, err)

	return metadata
}

func (sp *liveSP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sp.mu.Lock()
	defer sp.mu.Unlock()

	soap := strings.HasPrefix(r.Header.Get("Content-Type"), "text/xml")
	if !soap && r.ParseForm() != nil {
		w.WriteHeader(http.StatusBadRequest)

		return
	}

	switch {
	case r.URL.Path == sp.config().AcsURL.Path:
		verified, err := sp.ParseResponse(r, sp.requestIDs)
		sp.assertion, sp.err = verified.Assertion(), err
		sp.relayState = r.Form.Get("RelayState")
		sp.capture("response.xml", r.Form.Get("SAMLResponse"), r.Method)
	case r.URL.Path == sp.config().SloURL.Path && (soap || r.Form.Has("SAMLRequest")):
		sp.capture("logout-request.xml", r.Form.Get("SAMLRequest"), r.Method)

		answered, err := sp.HandleLogoutRequest(w, r, func(request *saml.LogoutRequest) error {
			sp.ended = append(sp.ended, *request)

			return nil
		})

		if sp.logoutErr = err; !answered {
			w.WriteHeader(http.StatusBadRequest)
		}
	case r.URL.Path == sp.config().SloURL.Path:
		sp.capture("logout-response.xml", r.Form.Get("SAMLResponse"), r.Method)
		sp.logoutErr = sp.ValidateLogoutResponseRequest(r, sp.requestIDs)
		sp.answered = true
	default:
		http.NotFound(w, r)
	}
}

func (sp *liveSP) capture(name, message, method string) {
	decoded, err := base64.StdEncoding.DecodeString(message)
	if err != nil {
		return
	}

	if method == http.MethodGet && len(decoded) != 0 {
		if decoded, err = io.ReadAll(flate.NewReader(bytes.NewReader(decoded))); err != nil {
			return
		}
	}

	sp.message = decoded

	liveCapture(sp.t, name, decoded)
}

func (sp *liveSP) login(b *liveBrowser, binding, responseBinding string, change func(request *saml.AuthnRequest)) {
	sp.t.Helper()

	request, err := sp.MakeAuthenticationRequest(context.Background(), sp.GetSSOBindingLocation(context.Background(), binding), binding, responseBinding)
	require.NoError(sp.t, err)

	if change != nil {
		change(request)

		request.Signature = nil

		if binding == saml.HTTPPostBinding {
			require.NoError(sp.t, sp.SignAuthnRequest(context.Background(), request))
		}
	}

	sp.requestIDs, sp.assertion, sp.err, sp.message = []string{request.ID}, nil, nil, nil

	if binding == saml.HTTPRedirectBinding {
		target, err := sp.RedirectURL(context.Background(), request, liveRelayState)
		require.NoError(sp.t, err)
		b.get(sp.t, target.String())

		return
	}

	form, err := sp.PostForm(context.Background(), request, liveRelayState, "")
	require.NoError(sp.t, err)

	action, values := liveFormFields(string(form))
	b.submit(sp.t, action, values)
}

func (sp *liveSP) requireLogin(b *liveBrowser) *saml.Assertion {
	sp.t.Helper()

	require.NoError(sp.t, sp.err, liveError(sp.err))
	require.NotNil(sp.t, sp.assertion, "there is no response: %s", b.where())
	require.NotNil(sp.t, sp.assertion.Subject.NameID)

	return sp.assertion
}

func (sp *liveSP) logout(b *liveBrowser, binding string) {
	sp.t.Helper()

	var indexes []string
	if len(sp.assertion.AuthnStatements) != 0 && sp.assertion.AuthnStatements[0].SessionIndex != "" {
		indexes = append(indexes, sp.assertion.AuthnStatements[0].SessionIndex)
	}

	request, err := sp.MakeSessionLogoutRequest(context.Background(), sp.GetSLOBindingLocation(context.Background(), binding), *sp.assertion.Subject.NameID, indexes...)
	require.NoError(sp.t, err)

	sp.requestIDs, sp.answered, sp.logoutErr = []string{request.ID}, false, nil

	if binding == saml.HTTPRedirectBinding {
		target, err := sp.RedirectURL(context.Background(), request, "logout")
		require.NoError(sp.t, err)
		b.get(sp.t, target.String())

		return
	}

	form, err := sp.PostForm(context.Background(), request, "logout", "")
	require.NoError(sp.t, err)

	action, values := liveFormFields(string(form))
	b.submit(sp.t, action, values)
}

func (sp *liveSP) requireLogout(b *liveBrowser) {
	sp.t.Helper()

	require.True(sp.t, sp.answered, "there is no LogoutResponse: %s", b.where())
	require.NoError(sp.t, sp.logoutErr, liveError(sp.logoutErr))
}

func liveSPs(sps ...*liveSP) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, sp := range sps {
			if sp.config().AcsURL.Host == r.URL.Host {
				sp.ServeHTTP(w, r)

				return
			}
		}

		http.NotFound(w, r)
	})
}

func liveBackChannel(t *testing.T, handler http.Handler) string {
	t.Helper()

	host := os.Getenv("SAML_INTEROP_HOST")
	if host == "" {
		host = "172.17.0.1"
	}

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(host, "0"))
	require.NoError(t, err, "set SAML_INTEROP_HOST to an address of this machine that the containers can reach")

	server := httptest.NewUnstartedServer(handler)
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)

	return server.URL
}

type liveIDP struct {
	*samlidp.Provider

	t        *testing.T
	config   *samlidp.Config
	sessions *liveSessions
	sp       *saml.EntityDescriptor
	errs     []string
	handler  http.Handler
}

type liveSessions struct {
	logoutStates

	session      *saml.Session
	participants []samlidp.SessionParticipant
	terminated   int
	result       *samlidp.LogoutResult
}

func (s *liveSessions) GetSession(context.Context, http.ResponseWriter, *http.Request, *samlidp.AuthnRequest) (*saml.Session, error) {
	return s.session, nil
}

func (s *liveSessions) GetForcedSession(context.Context, http.ResponseWriter, *http.Request, *samlidp.AuthnRequest) (*saml.Session, error) {
	s.session.CreateTime = time.Now()

	return s.session, nil
}

func (s *liveSessions) GetLogoutSessions(context.Context, *http.Request, *samlidp.LogoutRequest) ([]*saml.Session, error) {
	return []*saml.Session{s.session}, nil
}

func (s *liveSessions) GetBrowserLogoutSession(context.Context, *http.Request, *samlidp.LogoutRequest) (*saml.Session, error) {
	return s.session, nil
}

func (s *liveSessions) TerminateSession(context.Context, http.ResponseWriter, *http.Request, *saml.Session) error {
	s.terminated++

	return nil
}

func (s *liveSessions) AddSessionParticipant(_ context.Context, _ *saml.Session, participant samlidp.SessionParticipant) error {
	s.participants = append(s.participants, participant)

	return nil
}

func (s *liveSessions) CloseSessionParticipants(context.Context, *saml.Session) ([]samlidp.SessionParticipant, error) {
	return s.participants, nil
}

func (s *liveSessions) SessionParticipants(context.Context, *saml.Session) ([]samlidp.SessionParticipant, error) {
	return s.participants, nil
}

func (s *liveSessions) FinishLogout(_ context.Context, w http.ResponseWriter, _ *http.Request, result *samlidp.LogoutResult) {
	s.result = result

	w.WriteHeader(http.StatusNoContent)
}

func newLiveIDP(t *testing.T, user string) *liveIDP {
	t.Helper()

	key, certificate := interopKey(t, "idp-signing-rsa")

	idp := &liveIDP{t: t, sessions: &liveSessions{session: &saml.Session{
		ID:                     "session-" + user,
		Index:                  "index-" + user,
		CreateTime:             time.Now(),
		ExpireTime:             time.Now().Add(time.Hour),
		NameID:                 user + "@example.com",
		NameIDFormat:           string(saml.EmailAddressNameIDFormat),
		UserName:               user,
		UserEmail:              user + "@example.com",
		UserCommonName:         "Alice Example",
		UserGivenName:          "Alice",
		UserSurname:            "Example",
		EduPersonPrincipalName: user + "@example.com",
	}}}

	idp.config = &samlidp.Config{
		HTTPClient:                            &http.Client{Transport: liveNetwork(), Timeout: 30 * time.Second},
		SigningKeys:                           []saml.SigningKey{{ID: "interop", Signer: key, Certificate: certificate}},
		MetadataURL:                           mustParseURL("https://idp.example.com/saml/metadata"),
		SSOURL:                                mustParseURL("https://idp.example.com/saml/sso"),
		LogoutURL:                             mustParseURL("https://idp.example.com/saml/slo"),
		SessionProvider:                       idp.sessions,
		LogoutResultHandler:                   idp.sessions,
		NameIDProvider:                        samlidp.PersistentNameIDProvider{Secret: []byte("0123456789abcdef0123456789abcdef")},
		AllowInsecureServiceProviderEndpoints: true,
		Observer: saml.ObserverFunc(func(_ context.Context, event saml.Event) {
			if event.Err != nil {
				idp.errs = append(idp.errs, liveError(event.Err))
			}
		}),
	}

	idp.Provider = samlidp.New(&samlidp.Store{
		ArtifactStore:              samlidp.NewMemoryArtifactStore(10),
		LogoutSessionProvider:      idp.sessions,
		SessionParticipantProvider: idp.sessions,
		LogoutStateProvider:        idp.sessions,
		ServiceProviderProvider: serviceProviders(func(_ context.Context, id string) (saml.RegisteredServiceProvider, error) {
			if idp.sp == nil || idp.sp.EntityID != id {
				return nil, os.ErrNotExist
			}

			return idp.sp, nil
		}),
	}, idp.config)

	return idp
}

func (idp *liveIDP) metadata() []byte {
	metadata, err := xml.Marshal(idp.Metadata(idp.t.Context()))
	require.NoError(idp.t, err)

	return metadata
}

func (idp *liveIDP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/start-logout":
		require.NoError(idp.t, idp.StartLogout(w, r, idp.sessions.session, ""))
	default:
		if idp.handler == nil {
			idp.handler = idp.Handler(context.Background())
		}

		if r.ParseForm() == nil {
			for _, name := range []string{"SAMLRequest", "SAMLResponse"} {
				(&liveSP{t: idp.t}).capture("sp-"+strings.TrimPrefix(r.URL.Path, "/saml/")+"-"+name+".xml", r.Form.Get(name), r.Method)
			}
		}

		idp.handler.ServeHTTP(w, r)
	}
}

type liveAPI struct {
	base   string
	header http.Header

	authorize func(t *testing.T) http.Header
}

func (a *liveAPI) call(t *testing.T, method, path, contentType string, body []byte, allowed ...int) []byte {
	t.Helper()

	r, err := http.NewRequestWithContext(t.Context(), method, a.base+path, bytes.NewReader(body))
	require.NoError(t, err)

	maps.Copy(r.Header, a.header)

	if a.authorize != nil {
		maps.Copy(r.Header, a.authorize(t))
	}

	r.Header.Set("Content-Type", contentType)

	resp, err := (&http.Client{Transport: liveNetwork(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(r)
	require.NoError(t, err)

	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	if resp.StatusCode/100 != 2 && !slices.Contains(allowed, resp.StatusCode) {
		require.Failf(t, "unexpected answer", "%s %s: %d %s", method, path, resp.StatusCode, data)
	}

	if location := resp.Header.Get("Location"); len(data) == 0 && location != "" {
		return []byte(location)
	}

	return data
}

func (a *liveAPI) json(t *testing.T, method, path string, body, result any, allowed ...int) {
	t.Helper()

	var data []byte

	if body != nil {
		var err error

		data, err = json.Marshal(body)
		require.NoError(t, err)
	}

	data = a.call(t, method, path, "application/json", data, allowed...)
	if result != nil {
		require.NoError(t, json.Unmarshal(data, result), string(data))
	}
}

func liveMetadata(t *testing.T, metadata []byte) *saml.EntityDescriptor {
	t.Helper()

	liveCapture(t, "metadata.xml", metadata)

	descriptor, err := samlsp.ParseIdentityProviderMetadata(metadata, samlsp.IdentityProviderMetadataOptions{})
	require.NoError(t, err)

	return descriptor
}

func assertLiveAttribute(t *testing.T, assertion *saml.Assertion, name string, values ...string) {
	t.Helper()

	var got []string

	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			if attribute.Name == name || attribute.FriendlyName == name {
				for _, value := range attribute.Values {
					got = append(got, value.Value)
				}
			}
		}
	}

	assert.Equal(t, values, got)
}

func interopKeyPEM(t *testing.T, name string) string {
	t.Helper()

	data, err := os.ReadFile(keysDir + "/" + name)
	require.NoError(t, err)

	return string(data)
}

func liveGet(t *testing.T, target string) []byte {
	t.Helper()

	return (&liveAPI{}).call(t, http.MethodGet, target, "", nil)
}

type serviceProviders func(ctx context.Context, id string) (saml.RegisteredServiceProvider, error)

func (f serviceProviders) GetServiceProvider(ctx context.Context, id string) (saml.RegisteredServiceProvider, error) {
	return f(ctx, id)
}

type logoutStates struct {
	states map[string]*samlidp.LogoutState
}

func (p *logoutStates) SaveLogoutState(_ context.Context, state *samlidp.LogoutState) error {
	if p.states == nil {
		p.states = map[string]*samlidp.LogoutState{}
	}

	saved := *state
	saved.Participants = slices.Clone(state.Participants)
	p.states[state.ID] = &saved

	return nil
}

func (p *logoutStates) LoadLogoutState(_ context.Context, id string) (*samlidp.LogoutState, error) {
	state, ok := p.states[id]
	if !ok {
		return nil, os.ErrNotExist
	}

	loaded := *state
	loaded.Participants = slices.Clone(state.Participants)

	return &loaded, nil
}

func (p *logoutStates) DeleteLogoutState(_ context.Context, id string) error {
	delete(p.states, id)

	return nil
}

func mustParseURL(s string) url.URL {
	parsed, err := url.Parse(s)
	if err != nil {
		panic(err)
	}

	return *parsed
}

func interopKey(t *testing.T, name string) (crypto.Signer, *x509.Certificate) {
	t.Helper()

	keyBlock, _ := pem.Decode([]byte(interopKeyPEM(t, name+".key")))
	require.NotNil(t, keyBlock)

	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	require.NoError(t, err)

	certificateBlock, _ := pem.Decode([]byte(interopKeyPEM(t, name+".crt")))
	require.NotNil(t, certificateBlock)

	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	require.NoError(t, err)

	return key.(crypto.Signer), certificate
}
