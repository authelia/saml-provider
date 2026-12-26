// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/xmlenc"
)

func TestInteropIDPMetadata(t *testing.T) {
	written := map[string]string{}

	for _, name := range slices.Sorted(maps.Keys(interopProfiles)) {
		file := interopProfiles[name].IDPMetadata
		if file == "" {
			continue
		}

		t.Run(name, func(t *testing.T) {
			got, err := xml.MarshalIndent(newInteropIDP(t, name).Metadata(context.Background()), "", "  ")
			require.NoError(t, err)

			if other, ok := written[file]; ok {
				assert.Equal(t, other, string(got), "profiles that publish %s differ", file)
			}

			written[file] = string(got)

			path := golden.Path(filepath.Join("interop", "idp", file))

			if os.Getenv("SAML_INTEROP_UPDATE") == "1" {
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
				require.NoError(t, os.WriteFile(path, got, 0o600))
			}

			want, err := os.ReadFile(path)
			require.NoError(t, err, "IdP metadata changed: run testdata/interop/generate.sh")
			assert.Equal(t, string(want), string(got), "IdP metadata changed: run testdata/interop/generate.sh")
		})
	}
}

func TestInterop(t *testing.T) {
	manifest := readInteropManifest(t)
	checkInteropManifest(t, manifest)

	for _, c := range manifest.Cases {
		t.Run(c.ID, func(t *testing.T) {
			if c.Skip != "" {
				t.Skip(c.Skip)
			}

			response := runInteropCase(t, c)

			if dir := os.Getenv("SAML_INTEROP_EMIT"); dir != "" {
				root, err := os.OpenRoot(dir)
				require.NoError(t, err)

				defer root.Close()

				require.NoError(t, root.WriteFile(c.ID+".b64", []byte(response), 0o600))
			}
		})
	}
}

func TestInteropIssued(t *testing.T) {
	got := map[string]interopIssued{}

	for _, c := range readInteropManifest(t).Cases {
		if !c.Expect.Artifact && !c.Expect.IssuesAssertion || c.Skip != "" {
			continue
		}

		t.Run(c.ID, func(t *testing.T) {
			checkInteropCase(t, c)

			r := newInteropReplay(t, c)
			r.run(t, c)
			got[c.ID] = r.issued[c.ID]
		})
	}

	data, err := json.MarshalIndent(got, "", "  ")
	require.NoError(t, err)

	data = append(data, '\n')
	path := golden.Path(filepath.Join("interop", "idp", "issued.json"))

	if os.Getenv("SAML_INTEROP_UPDATE") == "1" {
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}

	want, err := os.ReadFile(path)
	require.NoError(t, err, "what the identity provider issues changed: run testdata/interop/generate.sh")
	assert.Equal(t, string(want), string(data), "what the identity provider issues changed: run testdata/interop/generate.sh")
}

func TestInteropArtifactIsResolvedOnce(t *testing.T) {
	c := interopManifestCase(t, "artifact-resolve")
	r := newInteropReplay(t, c)

	r.run(t, c)

	_, again := r.serve(t, c)
	require.Equal(t, "ArtifactResponse", again.Tag)

	if status := again.FindElement("./Status/StatusCode"); assert.NotNil(t, status) {
		assert.Equal(t, saml.StatusSuccess, status.SelectAttrValue("Value", ""))
	}

	assert.Nil(t, again.FindElement("./Response"), "the message was given out twice")
}

func TestInteropReplayIgnoresWallClock(t *testing.T) {
	later := time.Date(2037, 1, 1, 0, 0, 0, 0, time.UTC)
	setTestNow(t, later)

	t.Run("Replay", func(t *testing.T) {
		runInteropCase(t, interopManifestCase(t, "authn-request-post-rsa-sha256"))
		runInteropCase(t, interopManifestCase(t, "authn-request-redirect-rsa-sha256"))
	})

	assert.True(t, testNow().Equal(later), "testNow was not restored after the replay")
}

func TestInteropRejectsUnknownCaseFields(t *testing.T) {
	valid := interopCase{ID: "x", SP: "sp-rsa", IDPProfile: "rsa", Binding: "post-signed", Request: "sp/requests/authn-request-post-rsa-sha256.form"}

	testCases := []struct {
		name string
		have interopCase
	}{
		{name: "IDPProfile", have: func(c interopCase) interopCase { c.IDPProfile = "nope"; return c }(valid)},
		{name: "Binding", have: func(c interopCase) interopCase { c.Binding = "nope"; return c }(valid)},
		{name: "SP", have: func(c interopCase) interopCase { c.SP = "nope"; return c }(valid)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tb := &fatalRecorder{TB: t}

			done := make(chan struct{})
			go func() {
				defer close(done)

				runInteropCase(tb, tc.have)
			}()

			<-done

			require.NotEmpty(t, tb.fatal, "the case did not fail")
			assert.Contains(t, tb.fatal, `"nope"`)
		})
	}
}

func TestInteropRejectsManifestThatRunsNothing(t *testing.T) {
	runnable := interopCase{ID: "runs", SP: "sp-rsa", IDPProfile: "rsa", Binding: "post-signed"}
	skipped := interopCase{ID: "x", SP: "sp-rsa", IDPProfile: "rsa", Binding: "post-signed", Skip: "declared"}
	unknown := skipped
	unknown.IDPProfile = "nope"

	testCases := []struct {
		name     string
		have     []interopCase
		expected string
	}{
		{"EveryCaseSkipped", []interopCase{skipped}, "all skipped"},
		{"SkippedUnknownName", []interopCase{runnable, unknown}, `unknown idp_profile "nope"`},
		{"DuplicateID", []interopCase{runnable, runnable}, `duplicate case id "runs"`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tb := &fatalRecorder{TB: t}

			done := make(chan struct{})

			go func() {
				defer close(done)

				checkInteropManifest(tb, interopManifest{Instant: interopInstant, Cases: tc.have})
			}()

			<-done

			assert.Contains(t, tb.fatal, tc.expected)
		})
	}
}

type interopManifest struct {
	PySAML2 string        `json:"pysaml2"`
	XMLSec1 string        `json:"xmlsec1"`
	Instant time.Time     `json:"instant"`
	Cases   []interopCase `json:"cases"`
}

type interopCase struct {
	ID           string        `json:"id"`
	Feature      string        `json:"feature"`
	MadeBy       string        `json:"made_by"`
	SP           string        `json:"sp"`
	IDPProfile   string        `json:"idp_profile"`
	Binding      string        `json:"binding"`
	Request      string        `json:"request"`
	RequestID    string        `json:"request_id"`
	RelayState   string        `json:"relay_state,omitempty"`
	Endpoint     string        `json:"endpoint,omitempty"`
	After        string        `json:"after,omitempty"`
	ArtifactOf   string        `json:"artifact_of,omitempty"`
	AssertionOf  string        `json:"assertion_of,omitempty"`
	Expect       interopExpect `json:"expect"`
	Verify       []string      `json:"verify"`
	VerifyWith   string        `json:"verify_with,omitempty"`
	VerifyReason string        `json:"verify_reason,omitempty"`
	Skip         string        `json:"skip,omitempty"`
}

type interopExpect struct {
	Outcome         string `json:"outcome"`
	SignatureMethod string `json:"signature_method"`

	DigestMethod       string `json:"digest_method,omitempty"`
	EncryptedAssertion bool   `json:"encrypted_assertion"`
	NameIDFormat       string `json:"name_id_format"`

	KeyTransportMethod string `json:"key_transport_method,omitempty"`

	ContentEncryptionMethod  string `json:"content_encryption_method,omitempty"`
	KeyTransportDigestMethod string `json:"key_transport_digest_method,omitempty"`
	KeyTransportMGF          string `json:"key_transport_mgf,omitempty"`

	KeyAgreementMethod string `json:"key_agreement_method,omitempty"`
	KeyWrapMethod      string `json:"key_wrap_method,omitempty"`

	EncryptedNameID     bool              `json:"encrypted_name_id,omitempty"`
	EncryptedAttributes map[string]string `json:"encrypted_attributes,omitempty"`

	NameID      string `json:"name_id,omitempty"`
	SecondLevel string `json:"second_level,omitempty"`

	Attributes map[string]string `json:"attributes,omitempty"`

	NoAssertion bool `json:"no_assertion,omitempty"`

	AuthnInstant string `json:"authn_instant,omitempty"`

	Artifact bool `json:"artifact,omitempty"`

	Destination string `json:"destination,omitempty"`

	IssuesAssertion bool   `json:"issues_assertion,omitempty"`
	AssertionOf     string `json:"assertion_of,omitempty"`
}

type interopProfile struct {
	IDPKey string

	IDPMetadata string

	Session func() *saml.Session

	Configure func(tb testing.TB, idp *Provider)
}

func interopEmailSession() *saml.Session {
	return &saml.Session{
		ID:           "interop",
		CreateTime:   interopInstant,
		ExpireTime:   interopInstant.Add(time.Hour),
		NameID:       "alice@example.com",
		NameIDFormat: string(saml.EmailAddressNameIDFormat),
		UserName:     "alice",
		UserEmail:    "alice@example.com",
	}
}

func interopEncryptionKey(sp string) string {
	if key, ok := interopEncryptionKeys[sp]; ok {
		return key
	}

	return sp
}

func newInteropIDP(tb testing.TB, profile string) *Provider {
	tb.Helper()

	p, ok := interopProfiles[profile]
	if !ok {
		tb.Fatalf("unknown idp_profile %q", profile)

		return nil
	}

	previous, randReader := testNow, saml.RandReader
	testNow = saml.FixedClock(interopInstant).Now
	saml.RandReader = rand.NewChaCha8(interopSeed)

	tb.Cleanup(func() { testNow, saml.RandReader = previous, randReader })

	key, cert := interopKey(tb, p.IDPKey)
	encryptionKey, encryptionCert := interopKey(tb, "idp-rsa")

	idp := &Provider{Store: &Store{
		ArtifactStore:        newTestArtifactStore(16),
		AssertionStore:       &interopAssertionStore{},
		ReplayStore:          newTestReplayStore(64),
		QuerySessionProvider: interopSessionProvider{session: p.Session},
		ServiceProviderProvider: &mockServiceProviderProvider{
			GetServiceProviderFunc: func(_ context.Context, entityID string) (saml.RegisteredServiceProvider, error) {
				for name, id := range interopServiceProviders {
					if id == entityID {
						return interopSPMetadata(tb, name), nil
					}
				}

				return nil, os.ErrNotExist
			},
		},
	}, Config: &Config{
		Clock:                        testClock{},
		SigningKeys:                  []saml.SigningKey{{ID: "interop", Signer: key, Certificate: cert}},
		EncryptionKey:                encryptionKey,
		EncryptionCertificate:        encryptionCert,
		MetadataURL:                  mustParseURL("https://idp.example.com/saml/metadata"),
		SSOURL:                       mustParseURL("https://idp.example.com/saml/sso"),
		AttributeServiceURL:          mustParseURL("https://idp.example.com/saml/attribute"),
		AuthnQueryServiceURL:         mustParseURL("https://idp.example.com/saml/authn-query"),
		AssertionIDRequestServiceURL: mustParseURL("https://idp.example.com/saml/assertion-id"),
		AssertionURIURL:              mustParseURL("https://idp.example.com/saml/assertion-uri"),
		URIRequesterAuthenticator:    interopURIRequester{},
		ArtifactResolutionURL:        mustParseURL("https://idp.example.com/saml/artifact"),
		WantAuthnRequestsSigned:      true,
		SessionProvider:              interopSessionProvider{session: p.Session},
	}}

	p.Configure(tb, idp)

	return idp
}

type interopSessionProvider struct {
	session func() *saml.Session
}

func (p interopSessionProvider) get() *saml.Session {
	if p.session != nil {
		return p.session()
	}

	return &saml.Session{
		ID:         "interop",
		CreateTime: interopInstant,
		ExpireTime: interopInstant.Add(time.Hour),
		NameID:     "alice",
		UserName:   "alice",
		UserEmail:  "alice@example.com",
	}
}

func (p interopSessionProvider) GetSession(context.Context, http.ResponseWriter, *http.Request, *AuthnRequest) (*saml.Session, error) {
	return p.get(), nil
}

func (p interopSessionProvider) names(nameID *saml.NameID) bool {
	session := p.get()

	return nameID != nil && nameID.Value == session.NameID && nameID.Format == session.NameIDFormat && session.NameIDFormat != ""
}

func (p interopSessionProvider) GetQuerySubject(_ context.Context, _ *http.Request, _ *QueryRequest, nameID *saml.NameID) (*saml.Session, error) {
	if !p.names(nameID) {
		return nil, nil
	}

	return p.get(), nil
}

func (p interopSessionProvider) GetAuthnSessions(_ context.Context, _ *http.Request, _ *QueryRequest, nameID *saml.NameID) ([]*saml.Session, error) {
	if !p.names(nameID) {
		return []*saml.Session{}, nil
	}

	return []*saml.Session{p.get()}, nil
}

type interopURIRequester struct{}

func (interopURIRequester) AuthenticateURIRequester(_ context.Context, r *http.Request) (string, error) {
	return r.Header.Get(interopRequesterHeader), nil
}

type interopAssertionStore struct {
	mu         sync.Mutex
	assertions map[string]*StoredAssertion
}

func (s *interopAssertionStore) SaveAssertion(_ context.Context, assertion *StoredAssertion) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.assertions == nil {
		s.assertions = map[string]*StoredAssertion{}
	}

	s.assertions[assertion.Assertion.SelectAttrValue("ID", "")] = assertion

	return nil
}

func (s *interopAssertionStore) GetAssertion(_ context.Context, id string) (*StoredAssertion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stored, ok := s.assertions[id]
	if !ok || !testNow().Before(stored.NotOnOrAfter) {
		return nil, os.ErrNotExist
	}

	return stored, nil
}

func interopSPMetadata(tb testing.TB, name string) *saml.EntityDescriptor {
	tb.Helper()

	if _, ok := interopServiceProviders[name]; !ok {
		tb.Fatalf("unknown sp %q", name)

		return nil
	}

	dir := golden.Path(filepath.Join("interop", "sp", "metadata"))
	if strings.HasPrefix(name, "node-saml") {
		dir = golden.Path(filepath.Join("interop", "node-saml", "metadata"))
	}

	data, err := os.ReadFile(filepath.Join(dir, name+".xml"))
	require.NoError(tb, err)

	metadata, err := ParseServiceProviderMetadata(data)
	require.NoError(tb, err)

	return metadata
}

func interopManifestCase(tb testing.TB, id string) interopCase {
	tb.Helper()

	for _, c := range readInteropManifest(tb).Cases {
		if c.ID == id {
			return c
		}
	}

	tb.Fatalf("no case %q in manifest.json", id)

	return interopCase{}
}

type fatalRecorder struct {
	testing.TB
	fatal string
}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	r.fatal = fmt.Sprintf(format, args...)

	runtime.Goexit()
}

func (r *fatalRecorder) Errorf(format string, args ...any) { r.fatal += fmt.Sprintf(format, args...) }

func (r *fatalRecorder) FailNow() { runtime.Goexit() }

func runInteropCase(tb testing.TB, c interopCase) string {
	tb.Helper()

	checkInteropCase(tb, c)

	return newInteropReplay(tb, c).run(tb, c)
}

func (r *interopReplay) run(tb testing.TB, c interopCase) string {
	tb.Helper()

	if c.After != "" {
		after := interopManifestCase(tb, c.After)
		require.Equal(tb, c.IDPProfile, after.IDPProfile, "case %s comes after a case of another profile", c.ID)

		r.run(tb, after)
	}

	r.checkNamesIssued(tb, c)

	if c.Expect.Artifact {
		artifact := r.serveArtifact(tb, c)
		r.issued[c.ID] = interopIssued{Artifact: artifact}

		return artifact
	}

	encoded, message := r.serve(tb, c)

	switch message.Tag {
	case "Assertion":
		require.Equal(tb, "uri", c.Binding, "an Assertion answers a request on the %s binding", c.Binding)

		if method := message.FindElement("./Signature/SignedInfo/SignatureMethod"); assert.NotNil(tb, method, "the Assertion is not signed") {
			assert.Equal(tb, c.Expect.SignatureMethod, method.SelectAttrValue("Algorithm", ""))
		}

		r.checkAssertion(tb, c, message)

		return encoded
	case "ArtifactResponse":
		message = r.checkArtifactResponse(tb, &c, message)
	default:
		require.Equal(tb, "Response", message.Tag)
	}

	checkInteropResponse(tb, c, message)

	if c.Expect.Outcome != "success" && c.Expect.Outcome != saml.StatusSuccess {
		return encoded
	}

	if c.Expect.NoAssertion {
		assert.Nil(tb, message.FindElement("./Assertion"), "an Assertion")
		assert.Nil(tb, message.FindElement("./EncryptedAssertion"), "an EncryptedAssertion")

		return encoded
	}

	assertion := message.FindElement("./Assertion")

	if c.Expect.EncryptedAssertion {
		assert.Nil(tb, assertion, "a plaintext Assertion beside the EncryptedAssertion")

		assertion = decryptInteropAssertion(tb, c, message)
	}

	if assert.NotNil(tb, assertion, "no Assertion") {
		r.checkAssertion(tb, c, assertion)
	}

	return encoded
}

func (r *interopReplay) checkAssertion(tb testing.TB, c interopCase, assertion *etree.Element) {
	tb.Helper()

	if c.Expect.IssuesAssertion {
		r.issued[c.ID] = interopIssued{AssertionID: assertion.SelectAttrValue("ID", "")}
	}

	if c.Expect.AssertionOf != "" {
		issued, ok := r.issued[c.Expect.AssertionOf]
		require.True(tb, ok, "case %s issued no assertion on this replay", c.Expect.AssertionOf)
		assert.Equal(tb, issued.AssertionID, assertion.SelectAttrValue("ID", ""), "the assertion of %s", c.Expect.AssertionOf)
	}

	checkInteropSubject(tb, c, assertion)
	checkInteropEncryptedAttributes(tb, c, assertion)
	checkInteropAttributes(tb, c, assertion)

	if c.Expect.AuthnInstant != "" {
		statements := assertion.FindElements("./AuthnStatement")
		if assert.Len(tb, statements, 1, "AuthnStatements") {
			assert.Equal(tb, c.Expect.AuthnInstant, statements[0].SelectAttrValue("AuthnInstant", ""))
		}
	}
}

func (r *interopReplay) checkNamesIssued(tb testing.TB, c interopCase) {
	tb.Helper()

	for of, value := range map[string]func(interopIssued) string{
		c.ArtifactOf:  func(i interopIssued) string { return i.Artifact },
		c.AssertionOf: func(i interopIssued) string { return i.AssertionID },
	} {
		if of == "" {
			continue
		}

		issued, ok := r.issued[of]
		require.True(tb, ok, "case %s issued nothing on this replay", of)

		body, err := os.ReadFile(golden.Path(filepath.Join("interop", c.Request)))
		require.NoError(tb, err)
		require.Contains(tb, string(body), value(issued),
			"the request names what %s didn't issue on this replay: run testdata/interop/generate.sh", of)
	}
}

func (r *interopReplay) serveArtifact(tb testing.TB, c interopCase) string {
	tb.Helper()

	body, err := os.ReadFile(golden.Path(filepath.Join("interop", c.Request)))
	require.NoError(tb, err)

	req := httptest.NewRequest(http.MethodPost, idpConfig(r.idp).SSOURL.String(), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	r.idp.ServeSSO(w, req)
	require.Equal(tb, http.StatusOK, w.Code, "%s", w.Body.String())

	match := interopArtifactInput.FindStringSubmatch(w.Body.String())
	require.NotNil(tb, match, "no SAMLart in %s", w.Body.String())
	assert.Nil(tb, interopResponseInput.FindStringSubmatch(w.Body.String()), "a SAMLResponse beside the artifact")

	encoded := html.UnescapeString(match[1])

	artifact, err := saml.ParseArtifact(encoded)
	require.NoError(tb, err)
	assert.Equal(tb, saml.ArtifactSourceID(r.idp.entityID(context.Background())), artifact.SourceID, "the SourceID of the artifact")
	assert.Equal(tb, uint16(0), artifact.EndpointIndex)

	return encoded
}

func (r *interopReplay) checkArtifactResponse(tb testing.TB, c *interopCase, artifactResponse *etree.Element) *etree.Element {
	tb.Helper()

	if status := artifactResponse.FindElement("./Status/StatusCode"); assert.NotNil(tb, status) {
		assert.Equal(tb, saml.StatusSuccess, status.SelectAttrValue("Value", ""))
	}

	assert.Equal(tb, c.RequestID, artifactResponse.SelectAttrValue("InResponseTo", ""))

	if method := artifactResponse.FindElement("./Signature/SignedInfo/SignatureMethod"); assert.NotNil(tb, method, "the ArtifactResponse is not signed") {
		assert.Equal(tb, c.Expect.SignatureMethod, method.SelectAttrValue("Algorithm", ""))
	}

	response := artifactResponse.FindElement("./Response")
	require.NotNil(tb, response, "the ArtifactResponse carries no Response")

	require.NotEmpty(tb, c.After, "an ArtifactResponse for a case that comes after none")

	c.RequestID = interopManifestCase(tb, c.After).RequestID
	c.Binding = "post-signed"

	return response
}

type interopReplay struct {
	idp    *Provider
	issued map[string]interopIssued
}

type interopIssued struct {
	Artifact    string `json:"artifact,omitempty"`
	AssertionID string `json:"assertion_id,omitempty"`
}

func newInteropReplay(tb testing.TB, c interopCase) *interopReplay {
	tb.Helper()

	return &interopReplay{idp: newInteropIDP(tb, c.IDPProfile), issued: map[string]interopIssued{}}
}

func (r *interopReplay) serve(tb testing.TB, c interopCase) (string, *etree.Element) {
	tb.Helper()

	body, err := os.ReadFile(golden.Path(filepath.Join("interop", c.Request)))
	require.NoError(tb, err)

	var req *http.Request

	switch c.Binding {
	case "redirect-signed":
		req = httptest.NewRequest(http.MethodGet, idpConfig(r.idp).SSOURL.String()+"?"+string(body), nil)
	case "post-signed":
		req = httptest.NewRequest(http.MethodPost, idpConfig(r.idp).SSOURL.String(), bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	case "soap":
		return r.serveSOAP(tb, c, body)
	case "uri":
		return r.serveURI(tb, c, body)
	default:
		tb.Fatalf("unknown binding %q", c.Binding)

		return "", nil
	}

	w := httptest.NewRecorder()
	r.idp.ServeSSO(w, req)
	require.Equal(tb, http.StatusOK, w.Code, "%s", w.Body.String())

	match := interopResponseInput.FindStringSubmatch(w.Body.String())
	require.NotNil(tb, match, "no SAMLResponse in %s", w.Body.String())

	if c.RelayState != "" {
		relayState := interopRelayStateInput.FindStringSubmatch(w.Body.String())
		require.NotNil(tb, relayState, "no RelayState in %s", w.Body.String())
		assert.Equal(tb, c.RelayState, html.UnescapeString(relayState[1]))
	}

	encoded := html.UnescapeString(match[1])

	decoded, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(tb, err)

	doc := etree.NewDocument()
	require.NoError(tb, doc.ReadFromBytes(decoded))
	require.Equal(tb, "Response", doc.Root().Tag)

	return encoded, doc.Root()
}

func (r *interopReplay) serveSOAP(tb testing.TB, c interopCase, body []byte) (string, *etree.Element) {
	tb.Helper()

	req := httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/"+c.Endpoint, bytes.NewReader(body))
	req.Header.Set("Content-Type", "text/xml")

	w := httptest.NewRecorder()
	interopEndpoints[c.Endpoint](r.idp)(w, req)
	require.Equal(tb, http.StatusOK, w.Code, "%s", w.Body.String())

	doc := etree.NewDocument()
	require.NoError(tb, doc.ReadFromBytes(w.Body.Bytes()))
	require.Equal(tb, "Envelope", doc.Root().Tag, "%s", w.Body.String())
	require.Equal(tb, "http://schemas.xmlsoap.org/soap/envelope/", doc.Root().NamespaceURI())

	soapBody := doc.Root().FindElement("./Body")
	require.NotNil(tb, soapBody, "no SOAP Body")
	require.Nil(tb, soapBody.FindElement("./Fault"), "a SOAP Fault: %s", w.Body.String())
	require.Len(tb, soapBody.ChildElements(), 1, "the SOAP Body holds other than one message")

	return base64.StdEncoding.EncodeToString(w.Body.Bytes()), soapBody.ChildElements()[0]
}

func (r *interopReplay) serveURI(tb testing.TB, c interopCase, query []byte) (string, *etree.Element) {
	tb.Helper()

	req := httptest.NewRequest(http.MethodGet, idpConfig(r.idp).AssertionURIURL.String()+"?"+string(query), nil)
	req.Header.Set(interopRequesterHeader, interopServiceProviders[c.SP])

	w := httptest.NewRecorder()
	r.idp.ServeAssertionURI(w, req)
	require.Equal(tb, http.StatusOK, w.Code, "%s", w.Body.String())
	assert.Equal(tb, "application/samlassertion+xml", w.Header().Get("Content-Type"))

	doc := etree.NewDocument()
	require.NoError(tb, doc.ReadFromBytes(w.Body.Bytes()))
	require.Equal(tb, "Assertion", doc.Root().Tag, "%s", w.Body.String())
	require.Equal(tb, samlcore.SamlAssertionNS, doc.Root().NamespaceURI())

	return base64.StdEncoding.EncodeToString(w.Body.Bytes()), doc.Root()
}

func checkInteropResponse(tb testing.TB, c interopCase, response *etree.Element) {
	tb.Helper()

	outcome := c.Expect.Outcome
	if outcome == "success" {
		outcome = saml.StatusSuccess
	}

	if status := response.FindElement("./Status/StatusCode"); assert.NotNil(tb, status) {
		assert.Equal(tb, outcome, status.SelectAttrValue("Value", ""))
	}

	assert.Equal(tb, c.RequestID, response.SelectAttrValue("InResponseTo", ""))

	if c.Binding != "soap" {
		destination := c.Expect.Destination
		if destination == "" {
			acs := interopSPMetadata(tb, c.SP).SPSSODescriptors[0].AssertionConsumerServices
			require.NotEmpty(tb, acs, "%s has no assertion consumer service", c.SP)

			destination = acs[0].Location
		}

		assert.Equal(tb, destination, response.SelectAttrValue("Destination", ""))
	}

	if method := response.FindElement("./Signature/SignedInfo/SignatureMethod"); assert.NotNil(tb, method, "the Response is not signed") {
		assert.Equal(tb, c.Expect.SignatureMethod, method.SelectAttrValue("Algorithm", ""))
	}

	if c.Expect.DigestMethod != "" {
		if method := response.FindElement("./Signature/SignedInfo/Reference/DigestMethod"); assert.NotNil(tb, method) {
			assert.Equal(tb, c.Expect.DigestMethod, method.SelectAttrValue("Algorithm", ""))
		}
	}

	if outcome == saml.StatusSuccess {
		assert.Equal(tb, c.Expect.EncryptedAssertion, response.FindElement("./EncryptedAssertion") != nil, "EncryptedAssertion")

		return
	}

	if c.Expect.SecondLevel != "" {
		if status := response.FindElement("./Status/StatusCode/StatusCode"); assert.NotNil(tb, status, "no second-level StatusCode") {
			assert.Equal(tb, c.Expect.SecondLevel, status.SelectAttrValue("Value", ""))
		}
	}

	assert.Nil(tb, response.FindElement("./Assertion"), "an Assertion in an error Response")
	assert.Nil(tb, response.FindElement("./EncryptedAssertion"), "an EncryptedAssertion in an error Response")
}

func checkInteropSubject(tb testing.TB, c interopCase, assertion *etree.Element) {
	tb.Helper()

	nameID := assertion.FindElement("./Subject/NameID")

	if c.Expect.EncryptedNameID {
		assert.Nil(tb, nameID, "a plaintext NameID")

		if encryptedID := assertion.FindElement("./Subject/EncryptedID"); assert.NotNil(tb, encryptedID, "no EncryptedID") {
			nameID = decryptInteropElement(tb, c, encryptedID, "NameID")
		}
	}

	if !assert.NotNil(tb, nameID) {
		return
	}

	assert.Equal(tb, c.Expect.NameIDFormat, nameID.SelectAttrValue("Format", ""))
	assert.NotEmpty(tb, nameID.Text())

	if c.Expect.NameID != "" {
		assert.Equal(tb, c.Expect.NameID, nameID.Text())
	}
}

func checkInteropEncryptedAttributes(tb testing.TB, c interopCase, assertion *etree.Element) {
	tb.Helper()

	for name, value := range c.Expect.EncryptedAttributes {
		assert.Nil(tb, assertion.FindElement(fmt.Sprintf("./AttributeStatement/Attribute[@Name=%q]", name)), "attribute %s in plaintext", name)

		var values []string

		for _, encrypted := range assertion.FindElements("./AttributeStatement/EncryptedAttribute") {
			attribute := decryptInteropElement(tb, c, encrypted, "Attribute")
			if attribute.SelectAttrValue("Name", "") != name {
				continue
			}

			for _, v := range attribute.FindElements("./AttributeValue") {
				values = append(values, v.Text())
			}
		}

		assert.Equal(tb, []string{value}, values, "decrypted values of attribute %s", name)
	}
}

func checkInteropAttributes(tb testing.TB, c interopCase, assertion *etree.Element) {
	tb.Helper()

	for name, value := range c.Expect.Attributes {
		var values []string

		for _, attribute := range assertion.FindElements(fmt.Sprintf("./AttributeStatement/Attribute[@Name=%q]", name)) {
			for _, v := range attribute.FindElements("./AttributeValue") {
				values = append(values, v.Text())
			}
		}

		assert.Equal(tb, []string{value}, values, "values of attribute %s", name)
	}
}

func decryptInteropAssertion(tb testing.TB, c interopCase, response *etree.Element) *etree.Element {
	tb.Helper()

	encryptedData := response.FindElement("./EncryptedAssertion/EncryptedData")
	require.NotNil(tb, encryptedData, "no EncryptedData in the EncryptedAssertion")

	if c.Expect.ContentEncryptionMethod != "" {
		if method := encryptedData.FindElement("./EncryptionMethod"); assert.NotNil(tb, method) {
			assert.Equal(tb, c.Expect.ContentEncryptionMethod, method.SelectAttrValue("Algorithm", ""))
		}
	}

	if c.Expect.KeyAgreementMethod != "" {
		if agreement := encryptedData.FindElement("./KeyInfo/EncryptedKey/KeyInfo/AgreementMethod"); assert.NotNil(tb, agreement, "no AgreementMethod") {
			assert.Equal(tb, c.Expect.KeyAgreementMethod, agreement.SelectAttrValue("Algorithm", ""))
		}

		if method := encryptedData.FindElement("./KeyInfo/EncryptedKey/EncryptionMethod"); assert.NotNil(tb, method) {
			assert.Equal(tb, c.Expect.KeyWrapMethod, method.SelectAttrValue("Algorithm", ""))
		}
	} else if method := encryptedData.FindElement("./KeyInfo/EncryptedKey/EncryptionMethod"); assert.NotNil(tb, method) {
		assert.Equal(tb, c.Expect.KeyTransportMethod, method.SelectAttrValue("Algorithm", ""))

		for want, path := range map[string]string{
			c.Expect.KeyTransportDigestMethod: "./DigestMethod",
			c.Expect.KeyTransportMGF:          "./MGF",
		} {
			if want == "" {
				continue
			}

			if el := method.FindElement(path); assert.NotNil(tb, el, "no %s in the key transport", path) {
				assert.Equal(tb, want, el.SelectAttrValue("Algorithm", ""))
			}
		}
	}

	if keyValue := interopEncryptionKeyValue(tb, c.SP); keyValue != nil {
		assert.Nil(tb, encryptedData.FindElement(".//EncryptedKey/KeyInfo//X509Certificate"), "a certificate the metadata doesn't have")

		got := encryptedData.FindElement("./KeyInfo/EncryptedKey/KeyInfo/KeyValue/RSAKeyValue")
		if assert.NotNil(tb, got, "the EncryptedKey doesn't name the KeyValue it is encrypted to") {
			for want, path := range map[string]string{keyValue.Modulus: "./Modulus", keyValue.Exponent: "./Exponent"} {
				if el := got.FindElement(path); assert.NotNil(tb, el, "no %s in the KeyValue of the EncryptedKey", path) {
					assert.Equal(tb, interopCryptoBinary(want), interopCryptoBinary(el.Text()), "the EncryptedKey names another key than the KeyValue: %s", path)
				}
			}
		}
	}

	key, _ := interopKey(tb, interopEncryptionKey(c.SP))

	plaintext, err := xmlenc.Decrypt(key, encryptedData)
	require.NoError(tb, err)

	doc := etree.NewDocument()
	require.NoError(tb, doc.ReadFromBytes(plaintext))
	require.Equal(tb, "Assertion", doc.Root().Tag)

	return doc.Root()
}

func decryptInteropElement(tb testing.TB, c interopCase, encrypted *etree.Element, tag string) *etree.Element {
	tb.Helper()

	encryptedData := encrypted.FindElement("./EncryptedData")
	require.NotNil(tb, encryptedData, "no EncryptedData in %s", encrypted.Tag)

	key, _ := interopKey(tb, interopEncryptionKey(c.SP))

	plaintext, err := xmlenc.Decrypt(key, encryptedData)
	require.NoError(tb, err)

	doc := etree.NewDocument()
	require.NoError(tb, doc.ReadFromBytes(plaintext))
	require.Equal(tb, tag, doc.Root().Tag)

	return doc.Root()
}

func interopEncryptionKeyValue(tb testing.TB, sp string) *saml.RSAKeyValue {
	tb.Helper()

	for _, kd := range interopSPMetadata(tb, sp).SPSSODescriptors[0].KeyDescriptors {
		if kd.Use != "encryption" || len(kd.KeyInfo.X509Data.X509Certificates) != 0 {
			continue
		}

		require.Len(tb, kd.KeyInfo.KeyValues, 1, "%s gives its encryption key without a certificate or a KeyValue", sp)
		require.NotNil(tb, kd.KeyInfo.KeyValues[0].RSAKeyValue)

		return kd.KeyInfo.KeyValues[0].RSAKeyValue
	}

	return nil
}

func interopCryptoBinary(s string) string {
	return strings.Join(strings.Fields(s), "")
}

func checkInteropManifest(tb testing.TB, manifest interopManifest) {
	tb.Helper()

	if !manifest.Instant.Equal(interopInstant) {
		tb.Fatalf("manifest instant %s is not %s", manifest.Instant, interopInstant)
	}

	runs, ids := 0, map[string]bool{}

	for _, c := range manifest.Cases {
		if ids[c.ID] {
			tb.Fatalf("duplicate case id %q", c.ID)
		}

		ids[c.ID] = true

		checkInteropCase(tb, c)

		if c.Skip == "" {
			runs++
		}
	}

	if runs == 0 {
		tb.Fatalf("no case of the manifest runs: %d cases, all skipped", len(manifest.Cases))
	}
}

func checkInteropCase(tb testing.TB, c interopCase) {
	tb.Helper()

	if _, ok := interopProfiles[c.IDPProfile]; !ok {
		tb.Fatalf("case %s: unknown idp_profile %q", c.ID, c.IDPProfile)
	}

	if _, ok := interopServiceProviders[c.SP]; !ok {
		tb.Fatalf("case %s: unknown sp %q", c.ID, c.SP)
	}

	if _, ok := interopBindings[c.Binding]; !ok {
		tb.Fatalf("case %s: unknown binding %q", c.ID, c.Binding)
	}

	if _, ok := interopEndpoints[c.Endpoint]; (c.Binding == "soap") != ok {
		tb.Fatalf("case %s: endpoint %q on binding %q", c.ID, c.Endpoint, c.Binding)
	}
}

func readInteropManifest(tb testing.TB) interopManifest {
	tb.Helper()

	data, err := os.ReadFile(golden.Path(filepath.Join("interop", "manifest.json")))
	require.NoError(tb, err)

	var manifest interopManifest
	require.NoError(tb, json.Unmarshal(data, &manifest))

	return manifest
}

var (
	_ QuerySessionProvider = interopSessionProvider{}
)
