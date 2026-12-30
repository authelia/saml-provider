// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
)

func TestMetadataResolverLoadsAFile(t *testing.T) {
	rt := newResolverTest(t)
	path := filepath.Join(t.TempDir(), "metadata.xml")

	require.NoError(t, os.WriteFile(path, []byte(testGroup(rt.in(24*time.Hour), sp1)), 0o600))

	resolver := rt.resolver(ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: path}}})

	require.NoError(t, resolver.Refresh(context.Background()))
	isServed(t, resolver, sp1)
	isNotExist(t, resolver, sp2)

	loaded := resolver.loader.Sources[0].Snapshot.Load()

	require.NoError(t, resolver.Refresh(context.Background()))
	assert.True(t, loaded == resolver.loader.Sources[0].Snapshot.Load())

	require.NoError(t, os.WriteFile(path, []byte(testGroup(rt.in(24*time.Hour), sp1, sp2)), 0o600))
	require.NoError(t, os.Chtimes(path, time.Now().Add(time.Minute), time.Now().Add(time.Minute)))
	require.NoError(t, resolver.Refresh(context.Background()))
	isServed(t, resolver, sp2)

	require.NoError(t, os.Remove(path))
	assert.ErrorContains(t, resolver.Refresh(context.Background()), path)
	isServed(t, resolver, sp2)
}

func TestMetadataResolverConditionalGet(t *testing.T) {
	testCases := []struct {
		name       string
		haveSet    func(s *metadataServer)
		haveHeader string
		expected   string
	}{
		{name: "ETag", haveSet: func(s *metadataServer) { s.etag = `"v1"` }, haveHeader: "If-None-Match", expected: `"v1"`},
		{name: "LastModified", haveSet: func(s *metadataServer) { s.lastModified = "Tue, 01 Dec 2015 00:00:00 GMT" }, haveHeader: "If-Modified-Since", expected: "Tue, 01 Dec 2015 00:00:00 GMT"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rt := newResolverTest(t)
			server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(24*time.Hour)+` cacheDuration="PT1H"`, sp1)))
			server.set(tc.haveSet)

			resolver := rt.resolver(ServiceProviderMetadataResolverOptions{
				Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
			})

			require.NoError(t, resolver.Refresh(context.Background()))
			assert.Equal(t, "", server.headers[0].Get(tc.haveHeader))

			loaded := resolver.loader.Sources[0].Snapshot.Load()

			rt.clock.Advance(time.Hour)
			require.NoError(t, resolver.Refresh(context.Background()))

			hits, notModified := server.count()
			assert.Equal(t, 2, hits)
			assert.Equal(t, 1, notModified)
			assert.Equal(t, tc.expected, server.headers[1].Get(tc.haveHeader))

			assert.True(t, loaded == resolver.loader.Sources[0].Snapshot.Load())
			isServed(t, resolver, sp1)

			status := resolver.Status()[0]
			assert.NoError(t, status.Err)
			assert.True(t, status.LastSuccess.Equal(rt.clock.Now()))
			assert.Equal(t, time.Hour, status.NextRefresh.Sub(rt.clock.Now()))

			server.set(func(s *metadataServer) {
				s.etag, s.lastModified = "", ""
				s.body = signMetadataXML(t, testGroup(rt.in(24*time.Hour), sp2))
			})

			require.NoError(t, resolver.Refresh(context.Background()))
			isServed(t, resolver, sp2)
			isNotExist(t, resolver, sp1)
		})
	}
}

func TestMetadataResolverKeepsTheLastGoodCopyUntilItExpires(t *testing.T) {
	testCases := []struct {
		name string
		have func(rt *resolverTest, s *metadataServer)
	}{
		{name: "ServerError", have: func(_ *resolverTest, s *metadataServer) { s.status = http.StatusInternalServerError }},
		{name: "NotFound", have: func(_ *resolverTest, s *metadataServer) { s.status = http.StatusNotFound }},
		{name: "NotXML", have: func(_ *resolverTest, s *metadataServer) { s.body = "<html>" }},
		{name: "Unsigned", have: func(rt *resolverTest, s *metadataServer) { s.body = testGroup(rt.in(time.Hour), sp2) }},
		{name: "NoValidUntil", have: func(rt *resolverTest, s *metadataServer) { s.body = signMetadataXML(rt.t, testGroup("", sp2)) }},
		{name: "NoSP", have: func(rt *resolverTest, s *metadataServer) { s.body = signMetadataXML(rt.t, testGroup(rt.in(time.Hour))) }},
		{name: "Connection", have: func(_ *resolverTest, s *metadataServer) { s.CloseClientConnections(); s.Listener.Close() }},
		{name: "NotModified", have: func(_ *resolverTest, s *metadataServer) { s.status = http.StatusNotModified }},
		{name: "PartialAnswer", have: func(_ *resolverTest, s *metadataServer) { s.status = http.StatusPartialContent }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rt := newResolverTest(t)
			server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(24*time.Hour), sp1)))

			resolver := rt.resolver(ServiceProviderMetadataResolverOptions{
				Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
			})

			require.NoError(t, resolver.Refresh(context.Background()))

			loaded := rt.clock.Now()

			server.set(func(s *metadataServer) { tc.have(rt, s) })

			for _, wait := range []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute, 160 * time.Minute, 4 * time.Hour, 4 * time.Hour} {
				err := resolver.Refresh(context.Background())
				assert.ErrorContains(t, err, server.URL)

				status := resolver.Status()[0]
				assert.NotNil(t, status.Err)
				assert.True(t, status.LastSuccess.Equal(loaded))
				assert.True(t, status.LastAttempt.Equal(rt.clock.Now()))
				assert.Equal(t, wait, status.NextRefresh.Sub(rt.clock.Now()))
				assert.Equal(t, 1, status.Entities)

				isServed(t, resolver, sp1)
				isNotExist(t, resolver, sp2)

				rt.clock.Advance(time.Hour)
			}

			rt.clock.Advance(16*time.Hour + timeutil.DefaultMaxClockSkew - time.Second)
			isServed(t, resolver, sp1)

			rt.clock.Advance(time.Second)
			isNotExist(t, resolver, sp1)

			assert.NotNil(t, resolver.Refresh(context.Background()))
			assert.Equal(t, 0, resolver.Status()[0].Entities)
			assert.Nil(t, resolver.loader.Sources[0].Snapshot.Load())
		})
	}
}

func TestMetadataResolverAsTheProviderOfAnIdentityProvider(t *testing.T) {
	test := NewIdentityProviderTest(t)
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(time.Hour), sp1)))

	resolver := rt.resolver(ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	require.NoError(t, resolver.Refresh(context.Background()))

	test.Store().ServiceProviderProvider = resolver

	metadata, err := test.IDP.serviceProvider(httptest.NewRequest(http.MethodGet, "/", nil), sp1)
	require.NoError(t, err)
	assert.Equal(t, sp1, metadata.EntityID)

	_, err = test.IDP.serviceProvider(httptest.NewRequest(http.MethodGet, "/", nil), sp2)
	assert.True(t, errors.Is(err, os.ErrNotExist))

	rt.clock.Advance(time.Hour + timeutil.DefaultMaxClockSkew)

	_, err = test.IDP.serviceProvider(httptest.NewRequest(http.MethodGet, "/", nil), sp1)
	assert.True(t, errors.Is(err, os.ErrNotExist))
}

func TestMetadataResolverDefaultClockIsThatOfTheSystem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metadata.xml")
	validUntil := func(until time.Time) string {
		return fmt.Sprintf(` validUntil="%s"`, until.UTC().Format("2006-01-02T15:04:05Z"))
	}

	require.NoError(t, os.WriteFile(path, []byte(testSPRoot(sp1, validUntil(time.Now().Add(time.Hour)))), 0o600))

	resolver, err := NewServiceProviderMetadataResolver(ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: path}}})
	require.NoError(t, err)

	before := time.Now()

	require.NoError(t, resolver.Refresh(context.Background()))
	isServed(t, resolver, sp1)
	assert.False(t, resolver.Status()[0].LastSuccess.Before(before))
	assert.False(t, resolver.Status()[0].LastSuccess.After(time.Now()))

	require.NoError(t, os.WriteFile(path, []byte(testSPRoot(sp1, validUntil(time.Now().Add(-time.Hour)))), 0o600))

	resolver, err = NewServiceProviderMetadataResolver(ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: path}}})
	require.NoError(t, err)

	assert.Error(t, resolver.Refresh(context.Background()))
}

type resolverTest struct {
	t        *testing.T
	clock    *fakeClock
	verifier *saml.MetadataVerifier
}

func newResolverTest(t *testing.T) *resolverTest {
	t.Helper()

	clock := newFakeClockAt(time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC))

	setTestClock(t, clock.Now)

	_, cert := negotiationKey()

	return &resolverTest{t: t, clock: clock, verifier: &saml.MetadataVerifier{Clock: testClock{}, Certificates: []*x509.Certificate{cert}}}
}

func (rt *resolverTest) resolver(opts ServiceProviderMetadataResolverOptions) *ServiceProviderMetadataResolver {
	rt.t.Helper()

	opts.Clock = rt.clock
	if opts.RefreshJitter == 0 {
		opts.RefreshJitter = -1
	}

	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{}
	}

	resolver, err := NewServiceProviderMetadataResolver(opts)
	require.NoError(rt.t, err)

	rt.t.Cleanup(func() { assert.NoError(rt.t, resolver.Close()) })

	return resolver
}

func (rt *resolverTest) in(d time.Duration) string {
	return fmt.Sprintf(` validUntil="%s"`, rt.clock.Now().Add(d).UTC().Format("2006-01-02T15:04:05Z"))
}

func testSPDescriptor(entityID string) string {
	return `<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="` + entityID + `/acs" index="0"/></md:SPSSODescriptor>`
}

func testSPEntity(entityID string) string {
	return `<md:EntityDescriptor entityID="` + entityID + `">` + testSPDescriptor(entityID) + `</md:EntityDescriptor>`
}

func testSPRoot(entityID, attrs string) string {
	return `<md:EntityDescriptor` + resolverTestNamespace + ` ID="e" entityID="` + entityID + `"` + attrs + `>` + testSPDescriptor(entityID) + `</md:EntityDescriptor>`
}

func testGroup(attrs string, entityIDs ...string) string {
	var b strings.Builder

	b.WriteString(`<md:EntitiesDescriptor` + resolverTestNamespace + ` ID="agg"` + attrs + `>`)

	for _, entityID := range entityIDs {
		b.WriteString(testSPEntity(entityID))
	}

	b.WriteString(`</md:EntitiesDescriptor>`)

	return b.String()
}

type metadataServer struct {
	*httptest.Server

	mu           sync.Mutex
	body         string
	status       int
	etag         string
	lastModified string
	hits         int
	notModified  int
	headers      []http.Header
}

func newMetadataServer(t *testing.T, body string) *metadataServer {
	t.Helper()

	s := &metadataServer{body: body}
	s.Server = httptest.NewTestServer(t, s)
	s.Start()

	return s
}

func (s *metadataServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.hits++
	s.headers = append(s.headers, r.Header.Clone())

	if s.status != 0 {
		w.WriteHeader(s.status)
		return
	}

	if s.etag != "" {
		w.Header().Set("ETag", s.etag)
	}

	if s.lastModified != "" {
		w.Header().Set("Last-Modified", s.lastModified)
	}

	if (s.etag != "" && r.Header.Get("If-None-Match") == s.etag) || (s.lastModified != "" && r.Header.Get("If-Modified-Since") == s.lastModified) {
		s.notModified++

		w.WriteHeader(http.StatusNotModified)

		return
	}

	_, _ = w.Write([]byte(s.body)) //nolint:gosec // G705: the body is that of the test.
}

func (s *metadataServer) set(f func(s *metadataServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f(s)
}

func (s *metadataServer) count() (hits, notModified int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.hits, s.notModified
}

func isNotExist(t *testing.T, resolver *ServiceProviderMetadataResolver, entityID string) {
	t.Helper()

	_, err := resolver.GetServiceProvider(context.Background(), entityID)
	assert.True(t, errors.Is(err, os.ErrNotExist), "%s: %v", entityID, err)
}

func isServed(t *testing.T, resolver *ServiceProviderMetadataResolver, entityID string) {
	t.Helper()

	metadata, err := resolver.GetServiceProvider(context.Background(), entityID)
	if assert.NoError(t, err, entityID) {
		assert.Equal(t, entityID, metadata.GetEntityID())
	}
}
