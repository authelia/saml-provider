package saml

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
)

var _ ServiceProviderProvider = (*ServiceProviderMetadataQuery)(nil)

// metadataResponder is a responder of the Metadata Query Protocol. Its answers are by the path of the request as it was
// sent, and what isn't there is not found.
type metadataResponder struct {
	*httptest.Server

	mu       sync.Mutex
	answers  map[string]string
	status   int
	requests []*http.Request

	// block, when it isn't nil, is waited for before a request is answered, and arrived is sent to when one comes in.
	block   chan struct{}
	arrived chan struct{}
}

func newMetadataResponder(t *testing.T, tls bool) *metadataResponder {
	t.Helper()

	s := &metadataResponder{answers: map[string]string{}, arrived: make(chan struct{}, 100)}
	if tls {
		s.Server = httptest.NewTLSServer(s)
	} else {
		s.Server = httptest.NewServer(s)
	}

	t.Cleanup(s.Close)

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

const (
	sp1Path = "/mdq/entities/https:%2F%2Fsp1.example.org"
	sp2Path = "/mdq/entities/https:%2F%2Fsp2.example.org"
)

func (rt *resolverTest) query(s *metadataResponder, opts ServiceProviderMetadataQueryOptions) *ServiceProviderMetadataQuery {
	rt.t.Helper()

	opts.URL, opts.Clock, opts.RefreshJitter = s.URL+"/mdq/", rt.clock, -1
	if !opts.AllowUnsigned {
		opts.Verifier = rt.verifier
	}

	if opts.Observer == nil {
		opts.Observer = ObserverFunc(func(context.Context, Event) {})
	}

	q, err := NewServiceProviderMetadataQuery(opts)
	require.NoError(rt.t, err)

	return q
}

func queryServes(t *testing.T, q *ServiceProviderMetadataQuery, entityID string) {
	t.Helper()

	metadata, err := q.GetServiceProvider(nil, entityID)
	if assert.NoError(t, err) {
		assert.Equal(t, entityID, metadata.EntityID)
	}
}

func queryNotExist(t *testing.T, q *ServiceProviderMetadataQuery, entityID string) {
	t.Helper()

	metadata, err := q.GetServiceProvider(nil, entityID)
	assert.Nil(t, metadata)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// The examples of draft-young-md-query §3.2.1 and §3.2.4.
func TestMetadataQueryURL(t *testing.T) {
	q := &ServiceProviderMetadataQuery{base: "http://example.org/mdq/"}

	for entityID, expected := range map[string]string{
		"foo":                    "http://example.org/mdq/entities/foo",
		"blue/green+light blue":  "http://example.org/mdq/entities/blue%2Fgreen+light%20blue",
		"http://example.org/idp": "http://example.org/mdq/entities/http:%2F%2Fexample.org%2Fidp",
		"a?b#c%2F":               "http://example.org/mdq/entities/a%3Fb%23c%252F",
		"{sha1}00":               "http://example.org/mdq/entities/%7Bsha1%7D00",
		"../é":                   "http://example.org/mdq/entities/..%2F%C3%A9",
	} {
		assert.Equal(t, expected, q.entityURL(entityID))
	}
}

func TestMetadataQueryServesWhatItAsksFor(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)+` cacheDuration="PT1H"`))

	q := rt.query(s, ServiceProviderMetadataQueryOptions{})
	assert.Equal(t, 0, s.count())

	queryServes(t, q, sp1)
	queryServes(t, q, sp1)
	require.Equal(t, 1, s.count())

	// draft-young-md-query §2.3 and §2.4, and draft-young-md-query-saml §2.1.
	r := s.requests[0]
	assert.Equal(t, http.MethodGet, r.Method)
	assert.Equal(t, []string{"application/samlmetadata+xml"}, r.Header["Accept"])
	assert.Equal(t, "gzip", r.Header.Get("Accept-Encoding"))
	assert.Empty(t, r.Header.Get("If-None-Match"))

	// Once the cacheDuration has passed it is asked for again, on the condition that it changed (§2.4).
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

// draft-young-md-query-saml §3.1.3: an identifier may be that of several entities, which are then in a group.
func TestMetadataQueryAnswers(t *testing.T) {
	rt := newResolverTest(t)
	valid := rt.in(24 * time.Hour)

	for name, tc := range map[string]struct {
		answer string
		opts   ServiceProviderMetadataQueryOptions
		err    string
	}{
		"group":                 {answer: signMetadataXML(t, testGroup(valid, sp2, sp1))},
		"another entity":        {answer: signMetadataXML(t, testSPRoot(sp2, valid)), err: "has no metadata of"},
		"group of others":       {answer: signMetadataXML(t, testGroup(valid, sp2, sp3)), err: "has no metadata of"},
		"not signed":            {answer: testSPRoot(sp1, valid), err: "not signed"},
		"expired":               {answer: signMetadataXML(t, testSPRoot(sp1, rt.in(-time.Hour))), err: "expired"},
		"no validUntil":         {answer: signMetadataXML(t, testSPRoot(sp1, "")), err: "no validUntil"},
		"no validUntil, let be": {answer: signMetadataXML(t, testSPRoot(sp1, "")), opts: ServiceProviderMetadataQueryOptions{AllowMissingValidUntil: true}},
		"valid for too long":    {answer: signMetadataXML(t, testSPRoot(sp1, rt.in(15*24*time.Hour))), err: "valid for longer"},
		"too large":             {answer: signMetadataXML(t, testSPRoot(sp1, valid)), opts: ServiceProviderMetadataQueryOptions{MaxSize: 100}, err: "larger than 100"},
		"not metadata":          {answer: "<html/>", err: "must be an EntityDescriptor"},
	} {
		t.Run(name, func(t *testing.T) {
			var events []Event

			tc.opts.Observer = ObserverFunc(func(_ context.Context, event Event) { events = append(events, event) })

			s := newMetadataResponder(t, false)
			s.answers[sp1Path] = tc.answer
			q := rt.query(s, tc.opts)

			if tc.err == "" {
				queryServes(t, q, sp1)
				assert.Empty(t, events)

				return
			}

			for range 2 {
				_, err := q.GetServiceProvider(nil, sp1)
				assert.ErrorContains(t, err, tc.err)
				assert.NotErrorIs(t, err, os.ErrNotExist)
			}

			assert.Equal(t, 1, s.count(), "a failure is remembered")
			require.Len(t, events, 1)
			assert.Equal(t, EventMetadataRefresh, events[0].Kind)
		})
	}
}

func TestMetadataQueryNotFound(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	q := rt.query(s, ServiceProviderMetadataQueryOptions{
		Observer: ObserverFunc(func(context.Context, Event) { t.Error("an unknown entity is not a failure") }),
	})

	queryNotExist(t, q, sp1)
	queryNotExist(t, q, sp1)
	assert.Equal(t, 1, s.count())

	s.set(func() { s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour))) })

	rt.clock.Advance(DefaultMetadataQueryRetryInterval)
	queryServes(t, q, sp1)
	assert.Equal(t, 2, s.count())

	// An entity that the responder no longer knows was withdrawn, so it isn't served although it is still valid.
	s.set(func() { delete(s.answers, sp1Path) })
	rt.clock.Advance(DefaultMetadataMaxRefreshInterval)
	queryNotExist(t, q, sp1)

	// These can't be the segment of a path, or an entity ID, so nobody is asked.
	before := s.count()

	for _, entityID := range []string{"", ".", "..", strings.Repeat("a", 1025)} {
		queryNotExist(t, q, entityID)
	}

	assert.Equal(t, before, s.count())

	// SAMLCore §8.3.6 allows 1024 characters.
	queryNotExist(t, q, strings.Repeat("é", 1024))
	assert.Equal(t, before+1, s.count())
}

func TestMetadataQueryFilter(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)))

	allowed := false
	q := rt.query(s, ServiceProviderMetadataQueryOptions{Filter: func(*EntityDescriptor) bool { return allowed }})
	queryNotExist(t, q, sp1)

	allowed = true

	rt.clock.Advance(DefaultMetadataQueryRetryInterval)
	queryServes(t, q, sp1)
}

// What was loaded is served while the responder fails, until it expires.
func TestMetadataQueryServesWhatItHasOnFailure(t *testing.T) {
	for name, fail := range map[string]func(s *metadataResponder, t *testing.T){
		"status":         func(s *metadataResponder, _ *testing.T) { s.status = http.StatusInternalServerError },
		"another entity": func(s *metadataResponder, t *testing.T) { s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp2, "")) },
	} {
		t.Run(name, func(t *testing.T) {
			rt := newResolverTest(t)
			s := newMetadataResponder(t, false)
			s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)+` cacheDuration="PT1H"`))

			q := rt.query(s, ServiceProviderMetadataQueryOptions{AllowMissingValidUntil: true})
			queryServes(t, q, sp1)

			s.set(func() { fail(s, t) })
			rt.clock.Advance(time.Hour)
			queryServes(t, q, sp1)
			queryServes(t, q, sp1)
			assert.Equal(t, 2, s.count(), "it is not asked again before the retry interval")

			rt.clock.Advance(DefaultMetadataQueryRetryInterval)
			queryServes(t, q, sp1)
			assert.Equal(t, 3, s.count())

			rt.clock.Advance(23*time.Hour - DefaultMetadataQueryRetryInterval + defaultMaxClockSkew - time.Second)
			queryServes(t, q, sp1)

			// It expires although it isn't due to be asked for again.
			rt.clock.Advance(time.Second)

			_, err := q.GetServiceProvider(nil, sp1)
			assert.Error(t, err)
		})
	}
}

// Lookups of one entity at the same time are one request, which goes on when the one that began it is cancelled.
func TestMetadataQueryConcurrentLookups(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.answers[sp1Path] = signMetadataXML(t, testSPRoot(sp1, rt.in(24*time.Hour)))
	s.block = make(chan struct{})

	q := rt.query(s, ServiceProviderMetadataQueryOptions{})

	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)

	go func() {
		_, err := q.GetServiceProvider(httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil), sp1)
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

// MaxRequests bounds the requests at the same time, and one that can't be made in time fails.
func TestMetadataQueryMaxRequests(t *testing.T) {
	rt := newResolverTest(t)
	s := newMetadataResponder(t, false)
	s.block = make(chan struct{})

	q := rt.query(s, ServiceProviderMetadataQueryOptions{MaxRequests: 1, FetchTimeout: 200 * time.Millisecond})

	// This holds the only place, as a request that takes long would.
	q.requests <- struct{}{}

	_, err := q.GetServiceProvider(nil, sp1)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.ErrorContains(t, err, "too many requests")
	assert.Equal(t, 0, s.count())

	<-q.requests

	// A responder that doesn't answer is given up on.
	_, err = q.GetServiceProvider(nil, sp2)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	close(s.block)
}

// Entity IDs that don't exist are forgotten, and never displace metadata that was loaded.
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

// A lookup that others displace while it goes on is still the one that the next caller waits for, and is kept once it ends.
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

func TestMetadataQueryUnsigned(t *testing.T) {
	rt := newResolverTest(t)
	plain := newMetadataResponder(t, false)
	plain.answers[sp1Path] = testSPRoot(sp1, rt.in(24*time.Hour))

	s := newMetadataResponder(t, true)
	s.answers[sp1Path] = plain.answers[sp1Path]

	queryServes(t, rt.query(s, ServiceProviderMetadataQueryOptions{AllowUnsigned: true, HTTPClient: s.Client()}), sp1)

	// SAML2Int SDP-MD02: without a signature, the certificate of the server has to authenticate all of the way.
	redirector := httptest.NewTLSServer(http.RedirectHandler(plain.URL+sp1Path, http.StatusFound))
	defer redirector.Close()

	q, err := NewServiceProviderMetadataQuery(ServiceProviderMetadataQueryOptions{
		URL: redirector.URL + "/", AllowUnsigned: true, HTTPClient: redirector.Client(), Clock: rt.clock,
		Observer: ObserverFunc(func(context.Context, Event) {}),
	})
	require.NoError(t, err)

	_, err = q.GetServiceProvider(nil, sp1)
	assert.ErrorContains(t, err, "not https")
	assert.Equal(t, 0, plain.count())
}

func TestNewServiceProviderMetadataQueryRefusesOptions(t *testing.T) {
	rt := newResolverTest(t)
	withPassword := (&url.URL{Scheme: "https", User: url.UserPassword("u", t.Name()), Host: "mdq.example.org"}).String()

	for name, tc := range map[string]struct {
		opts ServiceProviderMetadataQueryOptions
		err  string
	}{
		"no URL":          {ServiceProviderMetadataQueryOptions{Verifier: rt.verifier}, "end with a slash"},
		"no slash":        {ServiceProviderMetadataQueryOptions{URL: withPassword, Verifier: rt.verifier}, "https://u:xxxxx@mdq.example.org must end with a slash"},
		"query":           {ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/?a=b", Verifier: rt.verifier}, "no query"},
		"empty query":     {ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/?", Verifier: rt.verifier}, "no query"},
		"fragment":        {ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/#", Verifier: rt.verifier}, "fragment"},
		"scheme":          {ServiceProviderMetadataQueryOptions{URL: "ftp://mdq.example.org/", Verifier: rt.verifier}, "http or https"},
		"no verifier":     {ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/"}, "must have a Verifier"},
		"unsigned http":   {ServiceProviderMetadataQueryOptions{URL: "http://mdq.example.org/", AllowUnsigned: true}, "must be an https URL"},
		"negative":        {ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/", Verifier: rt.verifier, MaxEntities: -1}, "negative"},
		"negative size":   {ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/", Verifier: rt.verifier, MaxSize: -1}, "negative"},
		"no certificates": {ServiceProviderMetadataQueryOptions{URL: "https://mdq.example.org/", Verifier: &MetadataVerifier{}}, "no certificates"},
	} {
		t.Run(name, func(t *testing.T) {
			q, err := NewServiceProviderMetadataQuery(tc.opts)
			assert.Nil(t, q)
			assert.ErrorContains(t, err, tc.err)
			assert.False(t, errors.Is(err, os.ErrNotExist))
		})
	}
}
