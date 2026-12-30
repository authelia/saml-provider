// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestMetadataQueryURL(t *testing.T) {
	q := &ServiceProviderMetadataQuery{base: "http://example.org/mdq/"}

	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{"Word", "foo", "http://example.org/mdq/entities/foo"},
		{"SlashAndSpace", "blue/green+light blue", "http://example.org/mdq/entities/blue%2Fgreen+light%20blue"},
		{"URL", "http://example.org/idp", "http://example.org/mdq/entities/http:%2F%2Fexample.org%2Fidp"},
		{"QueryAndFragment", "a?b#c%2F", "http://example.org/mdq/entities/a%3Fb%23c%252F"},
		{"Hash", "{sha1}00", "http://example.org/mdq/entities/%7Bsha1%7D00"},
		{"DotSegment", "../é", "http://example.org/mdq/entities/..%2F%C3%A9"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, q.entityURL(tc.have))
		})
	}
}

func TestMetadataQueryMaxRequests(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.block = make(chan struct{})

	q := rt.query(s, ServiceProviderMetadataQueryOptions{MaxRequests: 1, FetchTimeout: 200 * time.Millisecond})

	q.requests <- struct{}{}

	_, err := q.GetServiceProvider(context.Background(), sp1)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.ErrorContains(t, err, "too many requests")
	assert.Equal(t, 0, s.count())

	<-q.requests

	_, err = q.GetServiceProvider(context.Background(), sp2)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	close(s.block)
}

func TestMetadataQueryMaxEntities(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)))
	s.answers[sp2Path] = signMetadataXML(t, testSPRoot(sp2, rt.in(24*time.Hour)))

	q := rt.query(s, ServiceProviderMetadataQueryOptions{MaxEntities: 1})
	queryServes(t, q, sp1)

	for i := range 10 {
		queryNotExist(t, q, fmt.Sprintf("https://unknown%d.example.org", i))
	}

	assert.Len(t, q.entries, 2)

	before := s.count()

	queryServes(t, q, sp1)
	assert.Equal(t, before, s.count())

	queryServes(t, q, sp2)
	assert.Len(t, q.entries, q.found.Len()+q.missing.Len())
	assert.Equal(t, 1, q.found.Len())

	queryServes(t, q, sp1)
	assert.Equal(t, before+2, s.count(), "sp2 displaced sp1")
}

func TestMetadataQueryDisplacedLookupIsShared(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)))
	s.block = make(chan struct{})

	q := rt.query(s, ServiceProviderMetadataQueryOptions{MaxEntities: 1})

	first, pending := q.lookup(t.Context(), sp1)
	_, other := q.lookup(t.Context(), sp2)
	second, shared := q.lookup(t.Context(), sp1)

	assert.Same(t, first, second)
	assert.Equal(t, pending, shared)

	close(s.block)
	<-pending
	<-other

	before := s.count()

	queryServes(t, q, sp1)
	assert.Equal(t, before, s.count())
	assert.LessOrEqual(t, len(q.entries), 2)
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

func (s *metadataResponder) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.requests)
}

func (rt *resolverTest) query(s *metadataResponder, opts ServiceProviderMetadataQueryOptions) *ServiceProviderMetadataQuery {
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

	q, err := NewServiceProviderMetadataQuery(opts)
	require.NoError(rt.t, err)

	return q
}

func queryServes(t *testing.T, q *ServiceProviderMetadataQuery, entityID string) {
	t.Helper()

	metadata, err := q.GetServiceProvider(context.Background(), entityID)
	if assert.NoError(t, err) {
		assert.Equal(t, entityID, metadata.GetEntityID())
	}
}

func queryNotExist(t *testing.T, q *ServiceProviderMetadataQuery, entityID string) {
	t.Helper()

	metadata, err := q.GetServiceProvider(context.Background(), entityID)
	assert.Nil(t, metadata)
	assert.ErrorIs(t, err, os.ErrNotExist)
}
