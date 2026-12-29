// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlidp"
)

func TestMetadataQueryServesWhatItAsksFor(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)+` cacheDuration="PT1H"`))

	q := rt.query(s, samlidp.ServiceProviderMetadataQueryOptions{})
	assert.Equal(t, 0, s.count())

	queryServes(t, q, sp1)
	queryServes(t, q, sp1)
	require.Equal(t, 1, s.count())

	r := s.requests[0]
	assert.Equal(t, http.MethodGet, r.Method)
	assert.Equal(t, []string{"application/samlmetadata+xml"}, r.Header["Accept"])
	assert.Equal(t, "gzip", r.Header.Get("Accept-Encoding"))
	assert.Empty(t, r.Header.Get("If-None-Match"))

	rt.clock.Advance(time.Hour - time.Second)
	queryServes(t, q, sp1)
	assert.Equal(t, 1, s.count())

	rt.clock.Advance(time.Second)
	queryServes(t, q, sp1)
	require.Equal(t, 2, s.count())
	assert.NotEmpty(t, s.requests[1].Header.Get("If-None-Match"))

	queryServes(t, q, sp1)
	assert.Equal(t, 2, s.count())
}

func TestMetadataQueryAnswers(t *testing.T) {
	rt := newResolverTest(t)
	valid := rt.in(24 * time.Hour)

	testCases := []struct {
		name       string
		haveAnswer string
		haveOpts   samlidp.ServiceProviderMetadataQueryOptions
		expected   string
	}{
		{name: "Group", haveAnswer: signMetadataXML(t, testGroup(valid, sp2, sp1))},
		{name: "AnotherEntity", haveAnswer: signMetadataXML(t, testSPRoot(sp2, valid)), expected: "has no metadata of"},
		{name: "GroupOfOthers", haveAnswer: signMetadataXML(t, testGroup(valid, sp2, sp3)), expected: "has no metadata of"},
		{name: "NotSigned", haveAnswer: testSPRoot(sp1, valid), expected: "not signed"},
		{name: "Expired", haveAnswer: signMetadataXML(t, testSPRoot(sp1, rt.in(-time.Hour))), expected: "expired"},
		{name: "NoValidUntil", haveAnswer: signMetadataXML(t, testSPRoot(sp1, "")), expected: "no validUntil"},
		{name: "NoValidUntilLetBe", haveAnswer: signMetadataXML(t, testSPRoot(sp1, "")), haveOpts: samlidp.ServiceProviderMetadataQueryOptions{AllowMissingValidUntil: true}},
		{name: "ValidForTooLong", haveAnswer: signMetadataXML(t, testSPRoot(sp1, rt.in(15*24*time.Hour))), expected: "valid for longer"},
		{name: "TooLarge", haveAnswer: signMetadataXML(t, testSPRoot(sp1, valid)), haveOpts: samlidp.ServiceProviderMetadataQueryOptions{MaxSize: 100}, expected: "larger than 100"},
		{name: "NotMetadata", haveAnswer: "<html/>", expected: "must be an EntityDescriptor"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var events []saml.Event

			tc.haveOpts.Observer = saml.ObserverFunc(func(_ context.Context, event saml.Event) { events = append(events, event) })

			s := newMetadataResponder(t, false)
			s.answers[sp1Path] = tc.haveAnswer
			q := rt.query(s, tc.haveOpts)

			if tc.expected == "" {
				queryServes(t, q, sp1)
				assert.Empty(t, events)

				return
			}

			for range 2 {
				_, err := q.GetServiceProvider(context.Background(), sp1)
				assert.ErrorContains(t, err, tc.expected)
				assert.NotErrorIs(t, err, os.ErrNotExist)
			}

			assert.Equal(t, 1, s.count(), "a failure is remembered")
			require.Len(t, events, 1)
			assert.Equal(t, saml.EventMetadataRefresh, events[0].Kind)
			assert.Equal(t, s.URL+"/mdq/", events[0].MetadataSource)
			assert.Equal(t, sp1, events[0].ServiceProvider)
			assert.False(t, events[0].Verified)
		})
	}
}

func TestMetadataQueryNotFound(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	q := rt.query(s, samlidp.ServiceProviderMetadataQueryOptions{
		Observer: saml.ObserverFunc(func(context.Context, saml.Event) { assert.Fail(t, "an unknown entity is not a failure") }),
	})

	queryNotExist(t, q, sp1)
	queryNotExist(t, q, sp1)
	assert.Equal(t, 1, s.count())

	s.set(func() { s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour))) })

	rt.clock.Advance(saml.DefaultMetadataQueryRetryInterval)
	queryServes(t, q, sp1)
	assert.Equal(t, 2, s.count())

	s.set(func() { delete(s.answers, sp1Path) })
	rt.clock.Advance(saml.DefaultMetadataMaxRefreshInterval)
	queryNotExist(t, q, sp1)

	before := s.count()

	for _, entityID := range []string{"", ".", "..", strings.Repeat("a", 1025)} {
		queryNotExist(t, q, entityID)
	}

	assert.Equal(t, before, s.count())

	queryNotExist(t, q, strings.Repeat("é", 1024))
	assert.Equal(t, before+1, s.count())
}

func TestMetadataQueryFilter(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)))

	allowed := false
	q := rt.query(s, samlidp.ServiceProviderMetadataQueryOptions{Filter: func(*saml.EntityDescriptor) bool { return allowed }})
	queryNotExist(t, q, sp1)

	allowed = true

	rt.clock.Advance(saml.DefaultMetadataQueryRetryInterval)
	queryServes(t, q, sp1)
}

func TestMetadataQueryServesWhatItHasOnFailure(t *testing.T) {
	testCases := []struct {
		name string
		have func(s *metadataResponder, t *testing.T)
	}{
		{name: "Status", have: func(s *metadataResponder, _ *testing.T) { s.status = http.StatusInternalServerError }},
		{name: "AnotherEntity", have: func(s *metadataResponder, t *testing.T) { s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp2, "")) }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rt := newResolverTest(t)
			s := newMetadataResponder(t, false)
			s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)+` cacheDuration="PT1H"`))

			q := rt.query(s, samlidp.ServiceProviderMetadataQueryOptions{AllowMissingValidUntil: true})
			queryServes(t, q, sp1)

			s.set(func() { tc.have(s, t) })
			rt.clock.Advance(time.Hour)
			queryServes(t, q, sp1)
			queryServes(t, q, sp1)
			assert.Equal(t, 2, s.count(), "it is not asked again before the retry interval")

			rt.clock.Advance(saml.DefaultMetadataQueryRetryInterval)
			queryServes(t, q, sp1)
			assert.Equal(t, 3, s.count())

			rt.clock.Advance(23*time.Hour - saml.DefaultMetadataQueryRetryInterval + timeutil.DefaultMaxClockSkew - time.Second)
			queryServes(t, q, sp1)

			rt.clock.Advance(time.Second)

			_, err := q.GetServiceProvider(context.Background(), sp1)
			assert.Error(t, err)
		})
	}
}

func TestMetadataQueryConcurrentLookups(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)))
	s.block = make(chan struct{})

	q := rt.query(s, samlidp.ServiceProviderMetadataQueryOptions{})

	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)

	go func() {
		_, err := q.GetServiceProvider(ctx, sp1)
		first <- err
	}()

	<-s.arrived

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { queryServes(t, q, sp1) })
	}

	cancel()
	assert.ErrorIs(t, <-first, context.Canceled)

	close(s.block)
	wg.Wait()
	assert.Equal(t, 1, s.count())
}

func TestMetadataQueryUnsigned(t *testing.T) {
	rt := newResolverTest(t)
	plain := newMetadataResponder(t, false)
	plain.answers[sp1Path] = testSPRoot(sp1, rt.in(24*time.Hour))

	s := newMetadataResponder(t, true)
	s.answers[sp1Path] = plain.answers[sp1Path]

	queryServes(t, rt.query(s, samlidp.ServiceProviderMetadataQueryOptions{AllowUnsigned: true, HTTPClient: s.Client()}), sp1)

	redirector := httptest.NewTestServer(t, http.RedirectHandler(plain.URL+sp1Path, http.StatusFound))
	redirector.StartTLS()

	q, err := samlidp.NewServiceProviderMetadataQuery(samlidp.ServiceProviderMetadataQueryOptions{
		URL: redirector.URL + "/", AllowUnsigned: true, HTTPClient: redirector.Client(), Clock: rt.clock,
		Observer: saml.ObserverFunc(func(context.Context, saml.Event) {}),
	})
	require.NoError(t, err)

	_, err = q.GetServiceProvider(context.Background(), sp1)
	assert.ErrorContains(t, err, "not https")
	assert.Equal(t, 0, plain.count())
}

func TestNewServiceProviderMetadataQueryRefusesOptions(t *testing.T) {
	rt := newResolverTest(t)
	withPassword := (&url.URL{Scheme: "https", User: url.UserPassword("u", t.Name()), Host: "mdq.example.org"}).String()

	testCases := []struct {
		name     string
		have     samlidp.ServiceProviderMetadataQueryOptions
		expected string
	}{
		{"NoURL", samlidp.ServiceProviderMetadataQueryOptions{Verifier: rt.verifier}, "end with a slash"},
		{"NoSlash", samlidp.ServiceProviderMetadataQueryOptions{URL: withPassword, Verifier: rt.verifier}, "https://u:xxxxx@mdq.example.org must end with a slash"},
		{"Query", samlidp.ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/?a=b", Verifier: rt.verifier}, "no query"},
		{"EmptyQuery", samlidp.ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/?", Verifier: rt.verifier}, "no query"},
		{"Fragment", samlidp.ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/#", Verifier: rt.verifier}, "fragment"},
		{"Scheme", samlidp.ServiceProviderMetadataQueryOptions{URL: "ftp://mdq.example.org/", Verifier: rt.verifier}, "http or https"},
		{"NoVerifier", samlidp.ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/"}, "must have a Verifier"},
		{"UnsignedHTTP", samlidp.ServiceProviderMetadataQueryOptions{URL: "http://mdq.example.org/", AllowUnsigned: true}, "must be an https URL"},
		{"Negative", samlidp.ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/", Verifier: rt.verifier, MaxEntities: -1}, "negative"},
		{"NegativeSize", samlidp.ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/", Verifier: rt.verifier, MaxSize: -1}, "negative"},
		{"NoCertificates", samlidp.ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/", Verifier: &saml.MetadataVerifier{Clock: testClock{}}}, "no certificates"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			q, err := samlidp.NewServiceProviderMetadataQuery(tc.have)
			assert.Nil(t, q)
			assert.ErrorContains(t, err, tc.expected)
			assert.False(t, errors.Is(err, os.ErrNotExist))
		})
	}
}

func TestMetadataQueryCacheDurationOfZero(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)+` cacheDuration="PT0S"`))

	q := rt.query(s, samlidp.ServiceProviderMetadataQueryOptions{})
	queryServes(t, q, sp1)

	rt.clock.Advance(saml.DefaultMetadataMinRefreshInterval - time.Second)
	queryServes(t, q, sp1)
	assert.Equal(t, 1, s.count())

	rt.clock.Advance(time.Second)
	queryServes(t, q, sp1)
	assert.Equal(t, 2, s.count())
}

type metadataResponder struct {
	*httptest.Server

	mu       sync.Mutex
	answers  map[string]string
	status   int
	requests []*http.Request

	block   chan struct{}
	arrived chan struct{}
}

func newMetadataResponder(t *testing.T, tls bool) *metadataResponder {
	t.Helper()

	s := &metadataResponder{answers: map[string]string{}, arrived: make(chan struct{}, 100)}
	if tls {
		s.Server = httptest.NewTestServer(t, s)
		s.StartTLS()
	} else {
		s.Server = httptest.NewTestServer(t, s)
		s.Start()
	}

	return s
}

func (s *metadataResponder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, r)
	body, ok := s.answers[r.RequestURI]
	status, block := s.status, s.block
	s.mu.Unlock()

	s.arrived <- struct{}{}

	if block != nil {
		<-block
	}

	switch {
	case status != 0:
		w.WriteHeader(status)
		return
	case !ok:
		w.WriteHeader(http.StatusNotFound)
		return
	}

	etag := fmt.Sprintf("%q", fmt.Sprint(len(body)))
	w.Header().Set("ETag", etag)

	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Content-Encoding", "gzip")

	zw := gzip.NewWriter(w)
	_, _ = zw.Write([]byte(body))
	_ = zw.Close()
}

func (s *metadataResponder) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f()
}

func (s *metadataResponder) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.requests)
}

func (rt *resolverTest) query(s *metadataResponder, opts samlidp.ServiceProviderMetadataQueryOptions) *samlidp.ServiceProviderMetadataQuery {
	rt.t.Helper()

	opts.URL, opts.Clock, opts.RefreshJitter = s.URL+"/mdq/", rt.clock, -1

	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{}
	}

	if !opts.AllowUnsigned {
		opts.Verifier = rt.verifier
	}

	if opts.Observer == nil {
		opts.Observer = saml.ObserverFunc(func(context.Context, saml.Event) {})
	}

	q, err := samlidp.NewServiceProviderMetadataQuery(opts)
	require.NoError(rt.t, err)

	return q
}

func queryServes(t *testing.T, q *samlidp.ServiceProviderMetadataQuery, entityID string) { //nolint:unparam // The helper is as it is in the tests of package samlidp, which use all of it.
	t.Helper()

	metadata, err := q.GetServiceProvider(context.Background(), entityID)
	if assert.NoError(t, err) {
		assert.Equal(t, entityID, metadata.GetEntityID())
	}
}

func queryNotExist(t *testing.T, q *samlidp.ServiceProviderMetadataQuery, entityID string) {
	t.Helper()

	metadata, err := q.GetServiceProvider(context.Background(), entityID)
	assert.Nil(t, metadata)
	assert.ErrorIs(t, err, os.ErrNotExist)
}
