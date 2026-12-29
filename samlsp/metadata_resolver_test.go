// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlidp"
)

func TestMetadataResolverLoadsASignedAggregate(t *testing.T) {
	rt := newResolverTest(t)

	group := strings.Replace(testGroup(rt.in(7*24*time.Hour), sp1, sp2, sp3), `</md:EntitiesDescriptor>`, testIDPEntity+`</md:EntitiesDescriptor>`, 1)
	server := newMetadataServer(t, signMetadataXML(t, group))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	isNotExist(t, resolver, sp1)

	require.NoError(t, resolver.Refresh(context.Background()))

	isServed(t, resolver, sp1)
	isServed(t, resolver, sp2)
	isServed(t, resolver, sp3)
	isNotExist(t, resolver, "https://idp.example.org")
	isNotExist(t, resolver, "https://unknown.example.org")

	registered, err := resolver.GetServiceProvider(context.Background(), sp2)
	require.NoError(t, err)

	metadata := registered.GetMetadata()
	assert.True(t, metadata.ValidUntil.Equal(rt.clock.Now().Add(7*24*time.Hour)))
	assert.Len(t, metadata.SPSSODescriptors, 1)

	status := resolver.Status()
	require.Len(t, status, 1)
	assert.Equal(t, server.URL, status[0].Source)
	assert.Equal(t, 3, status[0].Entities)
	assert.NoError(t, status[0].Err)
	assert.True(t, status[0].LastSuccess.Equal(rt.clock.Now()))
	assert.True(t, status[0].ValidUntil.Equal(rt.clock.Now().Add(7*24*time.Hour)))

	assert.Contains(t, server.headers[0].Get("Accept"), "application/samlmetadata+xml")
}

func TestMetadataResolverLoadsASingleEntity(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testSPRoot(sp1, rt.in(time.Hour))))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	require.NoError(t, resolver.Refresh(context.Background()))
	isServed(t, resolver, sp1)
}

func TestMetadataResolverVerifiesAFileThatHasAVerifier(t *testing.T) {
	rt := newResolverTest(t)
	path := filepath.Join(t.TempDir(), "metadata.xml")

	require.NoError(t, os.WriteFile(path, []byte(testGroup(rt.in(24*time.Hour), sp1)), 0o600))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: path, Verifier: rt.verifier}}})

	assert.ErrorContains(t, resolver.Refresh(context.Background()), "metadata is not signed")
	isNotExist(t, resolver, sp1)
}

func TestMetadataResolverSchedule(t *testing.T) {
	const (
		minInterval = 5 * time.Minute
		maxInterval = 4 * time.Hour
	)

	testCases := []struct {
		name          string
		validUntil    time.Duration
		cacheDuration string
		expected      time.Duration
	}{
		{name: "CacheDuration", validUntil: 7 * 24 * time.Hour, cacheDuration: "PT1H", expected: time.Hour},
		{name: "NoCacheDurationIsTheMaximum", validUntil: 7 * 24 * time.Hour, expected: maxInterval},
		{name: "CacheDurationAboveTheMaximum", validUntil: 7 * 24 * time.Hour, cacheDuration: "P1D", expected: maxInterval},
		{name: "CacheDurationBelowTheMinimum", validUntil: 7 * 24 * time.Hour, cacheDuration: "PT1S", expected: minInterval},
		{name: "CacheDurationOfZero", validUntil: 7 * 24 * time.Hour, cacheDuration: "PT0S", expected: minInterval},
		{name: "CacheDurationOfZeroYears", validUntil: 7 * 24 * time.Hour, cacheDuration: "P0Y", expected: minInterval},
		{name: "CacheDurationBelowZero", validUntil: 7 * 24 * time.Hour, cacheDuration: "-PT1H", expected: minInterval},
		{name: "ValidUntilBeforeCacheDuration", validUntil: 40 * time.Minute, cacheDuration: "PT1H", expected: 30 * time.Minute},
		{name: "ValidUntilBeforeTheMaximum", validUntil: 2 * time.Hour, expected: 90 * time.Minute},
		{name: "ValidUntilTooNearForTheMinimum", validUntil: 4 * time.Minute, cacheDuration: "PT1H", expected: minInterval},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rt := newResolverTest(t)

			attrs := rt.in(tc.validUntil)
			if tc.cacheDuration != "" {
				attrs += ` cacheDuration="` + tc.cacheDuration + `"`
			}

			server := newMetadataServer(t, signMetadataXML(t, testGroup(attrs, sp1)))

			resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
				Sources:            []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
				MinRefreshInterval: minInterval,
				MaxRefreshInterval: maxInterval,
			})

			require.NoError(t, resolver.Refresh(context.Background()))
			assert.Equal(t, tc.expected, resolver.Status()[0].NextRefresh.Sub(rt.clock.Now()))
		})
	}
}

func TestMetadataResolverDefaultIntervals(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(7*24*time.Hour), sp1)))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	require.NoError(t, resolver.Refresh(context.Background()))
	assert.Equal(t, saml.DefaultMetadataMaxRefreshInterval, resolver.Status()[0].NextRefresh.Sub(rt.clock.Now()))

	server.set(func(s *metadataServer) { s.status = http.StatusBadGateway })

	assert.NotNil(t, resolver.Refresh(context.Background()))
	assert.Equal(t, saml.DefaultMetadataMinRefreshInterval, resolver.Status()[0].NextRefresh.Sub(rt.clock.Now()))
}

func TestMetadataResolverJitterOnlyShortensTheInterval(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(7*24*time.Hour)+` cacheDuration="PT1H"`, sp1)))

	previous := saml.RandReader
	saml.RandReader = strings.NewReader(strings.Repeat("\xff", 64) + strings.Repeat("\x00", 64))

	t.Cleanup(func() { saml.RandReader = previous })

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources:       []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
		RefreshJitter: 0.5,
	})

	require.NoError(t, resolver.Refresh(context.Background()))

	interval := resolver.Status()[0].NextRefresh.Sub(rt.clock.Now())
	assert.True(t, interval >= 30*time.Minute && interval < 31*time.Minute, "%s", interval)

	saml.RandReader = strings.NewReader(strings.Repeat("\x00", 64))

	require.NoError(t, resolver.Refresh(context.Background()))
	assert.Equal(t, time.Hour, resolver.Status()[0].NextRefresh.Sub(rt.clock.Now()))
}

func TestMetadataResolverRefreshesInTheBackground(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(7*24*time.Hour)+` cacheDuration="PT1H"`, sp1)))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	require.NoError(t, resolver.Start(context.Background()))
	rt.waitTimers(1)
	isServed(t, resolver, sp1)

	hits, _ := server.count()
	assert.Equal(t, 1, hits)

	server.set(func(s *metadataServer) {
		s.body = signMetadataXML(t, testGroup(rt.in(7*24*time.Hour)+` cacheDuration="PT1H"`, sp1, sp2))
	})

	rt.clock.Advance(59 * time.Minute)

	hits, _ = server.count()
	assert.Equal(t, 1, hits)
	isNotExist(t, resolver, sp2)

	rt.clock.Advance(time.Minute)
	rt.waitTimers(1)

	hits, _ = server.count()
	assert.Equal(t, 2, hits)
	isServed(t, resolver, sp2)

	rt.clock.Advance(time.Hour)
	rt.waitTimers(1)

	hits, _ = server.count()
	assert.Equal(t, 3, hits)
}

func TestMetadataResolverReportsTheSourceOfAFailedRefresh(t *testing.T) {
	testCases := []struct {
		name     string
		have     []string
		expected string
	}{
		{name: "OneServiceProvider", have: []string{sp1}, expected: sp1},
		{name: "ManyServiceProviders", have: []string{sp1, sp2}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rt := newResolverTest(t)
			server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(7*24*time.Hour)+` cacheDuration="PT1H"`, tc.have...)))
			observer := &saml.RecordingObserver{}

			resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
				Sources:  []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
				Observer: observer,
			})

			require.NoError(t, resolver.Start(context.Background()))
			rt.waitTimers(1)
			assert.Empty(t, observer.Events())

			server.set(func(s *metadataServer) { s.status = http.StatusBadGateway })

			rt.clock.Advance(time.Hour)
			rt.waitTimers(1)

			events := observer.Events()
			require.Len(t, events, 1)
			assert.Equal(t, saml.EventMetadataRefresh, events[0].Kind)
			assert.Equal(t, saml.OutcomeFailure, events[0].Outcome)
			assert.Equal(t, server.URL, events[0].MetadataSource)
			assert.Equal(t, tc.expected, events[0].ServiceProvider)
			assert.Equal(t, tc.expected != "", events[0].Verified)
		})
	}
}

func TestMetadataResolverReportsTheServiceProviderOfAFailedRefreshAfterItsMetadataExpired(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(90*time.Minute)+` cacheDuration="PT1H"`, sp1)))
	observer := &saml.RecordingObserver{}

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources:  []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
		Observer: observer,
	})

	require.NoError(t, resolver.Start(context.Background()))
	rt.waitTimers(1)

	server.set(func(s *metadataServer) { s.status = http.StatusBadGateway })

	for _, step := range []time.Duration{time.Hour, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute} {
		rt.clock.Advance(step)
		rt.waitTimers(1)
	}

	_, err := resolver.GetServiceProvider(context.Background(), sp1)
	require.ErrorIs(t, err, os.ErrNotExist)

	events := observer.Events()
	require.Len(t, events, 5)

	for _, event := range events {
		assert.Equal(t, server.URL, event.MetadataSource)
		assert.Equal(t, sp1, event.ServiceProvider)
	}
}

func TestMetadataResolverReportsTheSourceOfAFailedFirstLoad(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, "")
	server.set(func(s *metadataServer) { s.status = http.StatusBadGateway })

	observer := &saml.RecordingObserver{}
	location := strings.Replace(server.URL, "://", "://user:secret@", 1)

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources:  []saml.MetadataSource{{URL: location, Verifier: rt.verifier}},
		Observer: observer,
	})

	require.NoError(t, resolver.Start(context.Background()))
	rt.waitTimers(1)

	events := observer.Events()
	require.Len(t, events, 1)
	assert.Equal(t, resolver.Status()[0].Source, events[0].MetadataSource)
	assert.NotContains(t, events[0].MetadataSource, "secret")
	assert.Empty(t, events[0].ServiceProvider)
}

func TestMetadataResolverExpiredMetadataIsNotExist(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(24*time.Hour), sp1)))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	require.NoError(t, resolver.Refresh(context.Background()))
	isServed(t, resolver, sp1)

	rt.clock.Advance(48 * time.Hour)

	_, err := resolver.GetServiceProvider(context.Background(), sp1)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.ErrorIs(t, err, saml.ErrServiceProviderMetadataExpired)
	assert.ErrorContains(t, err, sp1)

	_, err = resolver.GetServiceProvider(context.Background(), sp2)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.NotErrorIs(t, err, saml.ErrServiceProviderMetadataExpired)
}

func TestMetadataResolverStartKeepsTheScheduleOfRefresh(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(7*24*time.Hour)+` cacheDuration="PT1H"`, sp1)))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	require.NoError(t, resolver.Refresh(context.Background()))
	require.NoError(t, resolver.Start(context.Background()))
	rt.waitTimers(1)

	hits, _ := server.count()
	assert.Equal(t, 1, hits)

	rt.clock.Advance(30 * time.Minute)
	require.NoError(t, resolver.Refresh(context.Background()))

	rt.clock.Advance(30 * time.Minute)
	rt.waitTimers(1)

	hits, _ = server.count()
	assert.Equal(t, 2, hits)

	rt.clock.Advance(30 * time.Minute)
	rt.waitTimers(1)

	hits, _ = server.count()
	assert.Equal(t, 3, hits)
}

func TestMetadataResolverNotModifiedDoesNotExtendValidity(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(time.Hour), sp1)))
	server.set(func(s *metadataServer) { s.etag = `"v1"` })

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	require.NoError(t, resolver.Refresh(context.Background()))

	rt.clock.Advance(2 * time.Hour)
	assert.ErrorContains(t, resolver.Refresh(context.Background()), "expired")
	isNotExist(t, resolver, sp1)

	_ = resolver.Refresh(context.Background())

	assert.Equal(t, "", server.headers[2].Get("If-None-Match"))
}

func TestMetadataResolverRecoversAfterAFailure(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(24*time.Hour), sp1)))
	server.set(func(s *metadataServer) { s.status = http.StatusServiceUnavailable })

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	require.NoError(t, resolver.Start(context.Background()))
	rt.waitTimers(1)
	isNotExist(t, resolver, sp1)
	assert.ErrorContains(t, resolver.Status()[0].Err, "503")

	server.set(func(s *metadataServer) { s.status = 0 })

	rt.clock.Advance(5 * time.Minute)
	rt.waitTimers(1)
	isServed(t, resolver, sp1)
	assert.NoError(t, resolver.Status()[0].Err)
	assert.Equal(t, saml.DefaultMetadataMaxRefreshInterval, resolver.Status()[0].NextRefresh.Sub(rt.clock.Now()))
}

func TestMetadataResolverSignature(t *testing.T) {
	rt := newResolverTest(t)

	signed := signMetadataXML(t, testSPRoot(sp1, rt.in(time.Hour)))
	evil := testSPEntity("https://evil.example.org")
	other := &saml.MetadataVerifier{Clock: testClock{}, Certificates: []*x509.Certificate{mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))}}

	signature := signed[strings.Index(signed, "<ds:Signature") : strings.Index(signed, "</ds:Signature>")+len("</ds:Signature>")]
	require.True(t, strings.Contains(signature, `URI="#e"`))

	moved := `<md:EntitiesDescriptor` + resolverTestNamespace + ` ID="e"` + rt.in(time.Hour) + `>` + signature + evil +
		strings.Replace(strings.Replace(signed, signature, "", 1), ` ID="e"`, ` ID="f"`, 1) + `</md:EntitiesDescriptor>`

	testCases := []struct {
		name         string
		haveBody     string
		haveVerifier *saml.MetadataVerifier
		expected     string
	}{
		{name: "Valid", haveBody: signed},
		{
			name:     "Unsigned",
			haveBody: testSPRoot(sp1, rt.in(time.Hour)),
			expected: "metadata is not signed",
		},
		{
			name:     "Tampered",
			haveBody: strings.Replace(signed, sp1+"/acs", "https://evil.example.org/acs", 1),
			expected: "cannot verify the signature of the metadata",
		},
		{
			name:     "ValidUntilExtended",
			haveBody: strings.Replace(signed, rt.in(time.Hour), rt.in(2*time.Hour), 1),
			expected: "cannot verify the signature of the metadata",
		},
		{
			name:         "WrongKey",
			haveBody:     signed,
			haveVerifier: other,
			expected:     "cannot verify the signature of the metadata",
		},
		{
			name:     "SignedEntityWrappedInAnUnsignedGroup",
			haveBody: `<md:EntitiesDescriptor` + resolverTestNamespace + ` ID="g"` + rt.in(time.Hour) + `>` + evil + signed + `</md:EntitiesDescriptor>`,
			expected: "metadata is not signed",
		},
		{
			name:     "SignatureMovedToANewRoot",
			haveBody: moved,
			expected: "cannot verify the signature of the metadata",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := newMetadataServer(t, tc.haveBody)

			verifier := rt.verifier
			if tc.haveVerifier != nil {
				verifier = tc.haveVerifier
			}

			resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
				Sources: []saml.MetadataSource{{URL: server.URL, Verifier: verifier}},
			})

			err := resolver.Refresh(context.Background())
			isNotExist(t, resolver, "https://evil.example.org")

			if tc.expected == "" {
				assert.NoError(t, err)
				isServed(t, resolver, sp1)

				return
			}

			assert.ErrorContains(t, err, tc.expected)
			isNotExist(t, resolver, sp1)
		})
	}
}

func TestMetadataResolverUsesOnlyTheSignedElement(t *testing.T) {
	rt := newResolverTest(t)

	signed := signMetadataXML(t, testSPRoot(sp1, rt.in(time.Hour)))
	server := newMetadataServer(t, `<!-- `+testSPRoot("https://evil.example.org", rt.in(time.Hour))+` -->`+signed+`<?evil?>`)

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	require.NoError(t, resolver.Refresh(context.Background()))
	isServed(t, resolver, sp1)
	isNotExist(t, resolver, "https://evil.example.org")
}

func TestMetadataResolverUnsignedURL(t *testing.T) {
	rt := newResolverTest(t)

	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(testSPRoot(sp1, rt.in(time.Hour))))
	}))
	server.StartTLS()

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources:    []saml.MetadataSource{{URL: server.URL, AllowUnsigned: true}},
		HTTPClient: server.Client(),
	})

	require.NoError(t, resolver.Refresh(context.Background()))
	isServed(t, resolver, sp1)

	resolver = rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, AllowUnsigned: true}},
	})

	assert.ErrorContains(t, resolver.Refresh(context.Background()), "certificate")
	isNotExist(t, resolver, sp1)
}

// SAML2Int SDP-MD02.
func TestMetadataResolverRedirectedToHTTP(t *testing.T) {
	rt := newResolverTest(t)
	unsigned := testSPRoot(sp1, rt.in(time.Hour))

	testCases := []struct {
		name         string
		haveBody     string
		haveSource   saml.MetadataSource
		haveRedirect func(req *http.Request, via []*http.Request) error
		expected     string
	}{
		{name: "Unsigned", haveBody: unsigned, haveSource: saml.MetadataSource{AllowUnsigned: true}, expected: "not https"},
		{
			name: "UnsignedWithACheckRedirect", haveBody: unsigned, haveSource: saml.MetadataSource{AllowUnsigned: true},
			haveRedirect: func(*http.Request, []*http.Request) error { return nil }, expected: "not https",
		},
		{name: "Signed", haveBody: signMetadataXML(t, unsigned), haveSource: saml.MetadataSource{Verifier: rt.verifier}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			plain := newMetadataServer(t, tc.haveBody)
			secure := httptest.NewTestServer(t, http.RedirectHandler(plain.URL, http.StatusFound))
			secure.StartTLS()

			client := *secure.Client()
			client.CheckRedirect = tc.haveRedirect

			tc.haveSource.URL = secure.URL
			signed := newMetadataServer(t, signMetadataXML(t, testSPRoot(sp2, rt.in(time.Hour))))
			resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
				Sources: []saml.MetadataSource{tc.haveSource, {URL: signed.URL, Verifier: rt.verifier}}, HTTPClient: &client,
			})

			err := resolver.Refresh(t.Context())
			isServed(t, resolver, sp2)

			if tc.expected == "" {
				require.NoError(t, err)
				isServed(t, resolver, sp1)

				return
			}

			require.ErrorContains(t, err, tc.expected)
			isNotExist(t, resolver, sp1)
		})
	}
}

func TestMetadataResolverValidity(t *testing.T) {
	const day = 24 * time.Hour

	testCases := []struct {
		name       string
		haveAttrs  func(rt *resolverTest) string
		haveSource saml.MetadataSource
		expected   string
	}{
		{
			name:      "WithinTheDefault",
			haveAttrs: func(rt *resolverTest) string { return rt.in(14 * day) },
		},
		{
			name:      "NoValidUntil",
			haveAttrs: func(*resolverTest) string { return "" },
			expected:  "metadata has no validUntil",
		},
		{
			name:      "OnlyACacheDuration",
			haveAttrs: func(*resolverTest) string { return ` cacheDuration="PT1H"` },
			expected:  "metadata has no validUntil",
		},
		{
			name:      "AValidUntilInAnotherNamespace",
			haveAttrs: func(rt *resolverTest) string { return ` xmlns:x="urn:x" x:` + strings.TrimSpace(rt.in(day)) },
			expected:  "metadata has no validUntil",
		},
		{
			name:      "ValidUntilInThePast",
			haveAttrs: func(rt *resolverTest) string { return rt.in(-time.Hour) },
			expected:  "metadata has expired",
		},
		{
			name:      "ValidUntilTheClockSkewAgo",
			haveAttrs: func(rt *resolverTest) string { return rt.in(-timeutil.DefaultMaxClockSkew) },
			expected:  "metadata has expired",
		},
		{
			name:      "ValidUntilWithinTheClockSkew",
			haveAttrs: func(rt *resolverTest) string { return rt.in(-timeutil.DefaultMaxClockSkew + time.Second) },
		},
		{
			name:      "ValidUntilNow",
			haveAttrs: func(rt *resolverTest) string { return rt.in(0) },
		},
		{
			name:      "ValidUntilAtTheDefault",
			haveAttrs: func(rt *resolverTest) string { return rt.in(14 * day) },
		},
		{
			name:      "ValidUntilBeyondTheDefaultWithinTheClockSkew",
			haveAttrs: func(rt *resolverTest) string { return rt.in(14*day + timeutil.DefaultMaxClockSkew) },
		},
		{
			name:      "ValidUntilBeyondTheDefaultAndTheClockSkew",
			haveAttrs: func(rt *resolverTest) string { return rt.in(14*day + timeutil.DefaultMaxClockSkew + time.Second) },
			expected:  "metadata is valid for longer than 336h0m0s",
		},
		{
			name:       "ValidUntilBeyondMaxValidity",
			haveAttrs:  func(rt *resolverTest) string { return rt.in(2 * day) },
			haveSource: saml.MetadataSource{MaxValidity: day},
			expected:   "metadata is valid for longer than 24h0m0s",
		},
		{
			name:       "ValidUntilWithinMaxValidity",
			haveAttrs:  func(rt *resolverTest) string { return rt.in(28 * day) },
			haveSource: saml.MetadataSource{MaxValidity: 28 * day},
		},
		{
			name:      "ValidUntilThatIsntATime",
			haveAttrs: func(*resolverTest) string { return ` validUntil="tomorrow"` },
			expected:  "invalid validUntil",
		},
		{
			name:       "NoValidUntilAllowed",
			haveAttrs:  func(*resolverTest) string { return "" },
			haveSource: saml.MetadataSource{AllowMissingValidUntil: true},
		},
		{
			name:       "ValidUntilInThePastWithAllowMissingValidUntil",
			haveAttrs:  func(rt *resolverTest) string { return rt.in(-timeutil.DefaultMaxClockSkew) },
			haveSource: saml.MetadataSource{AllowMissingValidUntil: true},
			expected:   "metadata has expired",
		},
		{
			name:       "ValidUntilTooFarWithAllowMissingValidUntil",
			haveAttrs:  func(rt *resolverTest) string { return rt.in(15 * day) },
			haveSource: saml.MetadataSource{AllowMissingValidUntil: true},
			expected:   "metadata is valid for longer than",
		},
	}

	for _, tc := range testCases {
		for _, root := range []string{"EntitiesDescriptor", "EntityDescriptor"} {
			t.Run(tc.name+"/"+root+"/URL", func(t *testing.T) {
				rt := newResolverTest(t)

				body := testGroup(tc.haveAttrs(rt), sp1)
				if root == "EntityDescriptor" {
					body = testSPRoot(sp1, tc.haveAttrs(rt))
				}

				tc := tc
				if tc.expected == "metadata has expired" {
					tc.expected = "signed metadata has expired"
				}

				server := newMetadataServer(t, signMetadataXML(t, body))

				source := tc.haveSource
				source.URL, source.Verifier = server.URL, rt.verifier

				resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{source}})
				checkValidity(t, resolver, tc.expected)
			})

			t.Run(tc.name+"/"+root+"/File", func(t *testing.T) {
				rt := newResolverTest(t)

				body := testGroup(tc.haveAttrs(rt), sp1)
				if root == "EntityDescriptor" {
					body = testSPRoot(sp1, tc.haveAttrs(rt))
				}

				source := tc.haveSource
				source.File = filepath.Join(t.TempDir(), "metadata.xml")

				require.NoError(t, os.WriteFile(source.File, []byte(body), 0o600))

				resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{source}})
				checkValidity(t, resolver, tc.expected)
			})
		}
	}
}

func TestMetadataResolverWithoutValidUntilIsServedUntilReplaced(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testSPRoot(sp1, "")))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier, AllowMissingValidUntil: true}},
	})

	require.NoError(t, resolver.Refresh(context.Background()))
	assert.True(t, resolver.Status()[0].ValidUntil.IsZero())

	server.set(func(s *metadataServer) { s.status = http.StatusInternalServerError })
	rt.clock.Advance(365 * 24 * time.Hour)

	assert.NotNil(t, resolver.Refresh(context.Background()))
	isServed(t, resolver, sp1)
}

func TestMetadataResolverSourcesInOrder(t *testing.T) {
	rt := newResolverTest(t)

	first := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(time.Hour), sp1, sp2)))
	second := newMetadataServer(t, signMetadataXML(t, strings.Replace(testGroup(rt.in(2*time.Hour), sp2, sp3), sp2+"/acs", sp2+"/second", 1)))
	path := filepath.Join(t.TempDir(), "metadata.xml")

	require.NoError(t, os.WriteFile(path, []byte(testSPRoot("https://local.example.org", "")), 0o600))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{
			{URL: first.URL, Verifier: rt.verifier},
			{URL: second.URL, Verifier: rt.verifier},
			{File: path, AllowMissingValidUntil: true},
		},
	})

	require.NoError(t, resolver.Refresh(context.Background()))

	for _, entityID := range []string{sp1, sp2, sp3, "https://local.example.org"} {
		isServed(t, resolver, entityID)
	}

	acs := func() string {
		metadata, err := resolver.GetServiceProvider(context.Background(), sp2)
		require.NoError(t, err)

		return metadata.GetMetadata().SPSSODescriptors[0].AssertionConsumerServices[0].Location
	}

	assert.Equal(t, sp2+"/acs", acs())

	first.set(func(s *metadataServer) { s.status = http.StatusInternalServerError })
	second.set(func(s *metadataServer) { s.body = signMetadataXML(t, testGroup(rt.in(2*time.Hour), sp2)) })

	err := resolver.Refresh(context.Background())
	assert.ErrorContains(t, err, first.URL)
	assert.False(t, strings.Contains(err.Error(), second.URL))
	isNotExist(t, resolver, sp3)

	rt.clock.Advance(time.Hour + timeutil.DefaultMaxClockSkew)
	isNotExist(t, resolver, sp1)
	assert.Equal(t, sp2+"/acs", acs())
	isServed(t, resolver, "https://local.example.org")
}

func TestMetadataResolverFilter(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(time.Hour), sp1, sp2, sp3)))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier, Filter: func(metadata *saml.EntityDescriptor) bool {
			return metadata.EntityID == sp2
		}}},
	})

	require.NoError(t, resolver.Refresh(context.Background()))
	isServed(t, resolver, sp2)
	isNotExist(t, resolver, sp1)
	isNotExist(t, resolver, sp3)
	assert.Equal(t, 1, resolver.Status()[0].Entities)
}

func TestMetadataResolverLimitsTheSize(t *testing.T) {
	rt := newResolverTest(t)

	body := signMetadataXML(t, testGroup(rt.in(time.Hour), sp1))
	server := newMetadataServer(t, body)
	path := filepath.Join(t.TempDir(), "metadata.xml")

	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))

	for _, source := range []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}, {File: path}} {
		resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{source}, MaxSize: int64(len(body)) - 1})

		assert.ErrorContains(t, resolver.Refresh(context.Background()), fmt.Sprintf("larger than %d bytes", len(body)-1))
		isNotExist(t, resolver, sp1)

		resolver = rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{source}, MaxSize: int64(len(body))})

		assert.NoError(t, resolver.Refresh(context.Background()))
		isServed(t, resolver, sp1)
	}
}

func TestMetadataResolverFetchTimeout(t *testing.T) {
	rt := newResolverTest(t)

	server := httptest.NewTestServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	server.Start()

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources:      []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
		FetchTimeout: 50 * time.Millisecond,
	})

	assert.ErrorContains(t, resolver.Refresh(context.Background()), "deadline exceeded")

	resolver = rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	assert.ErrorContains(t, resolver.Refresh(ctx), "context canceled")
}

func TestMetadataResolverSourceOverridesTheIntervals(t *testing.T) {
	rt := newResolverTest(t)
	attrs := rt.in(7*24*time.Hour) + ` cacheDuration="P1D"`
	single := newMetadataServer(t, signMetadataXML(t, testGroup(attrs, sp1)))
	aggregate := newMetadataServer(t, signMetadataXML(t, testGroup(attrs, sp2, sp3)))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{
			{URL: single.URL, Verifier: rt.verifier},
			{URL: aggregate.URL, Verifier: rt.verifier, MinRefreshInterval: time.Hour, MaxRefreshInterval: 12 * time.Hour},
			{URL: aggregate.URL + "/max", Verifier: rt.verifier, MaxRefreshInterval: 2 * time.Hour},
		},
		MinRefreshInterval: 10 * time.Minute,
		MaxRefreshInterval: 4 * time.Hour,
	})

	require.NoError(t, resolver.Refresh(context.Background()))

	status := resolver.Status()
	assert.Equal(t, 4*time.Hour, status[0].NextRefresh.Sub(rt.clock.Now()))
	assert.Equal(t, 12*time.Hour, status[1].NextRefresh.Sub(rt.clock.Now()))
	assert.Equal(t, 2*time.Hour, status[2].NextRefresh.Sub(rt.clock.Now()))

	single.set(func(s *metadataServer) { s.status = http.StatusBadGateway })
	aggregate.set(func(s *metadataServer) { s.status = http.StatusBadGateway })

	assert.Error(t, resolver.Refresh(context.Background()))
	assert.Error(t, resolver.Refresh(context.Background()))

	status = resolver.Status()
	assert.Equal(t, 20*time.Minute, status[0].NextRefresh.Sub(rt.clock.Now()))
	assert.Equal(t, 2*time.Hour, status[1].NextRefresh.Sub(rt.clock.Now()))
	assert.Equal(t, 20*time.Minute, status[2].NextRefresh.Sub(rt.clock.Now()))
}

func TestMetadataResolverSourceOverridesTheScheduleFromValidUntil(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(10*time.Hour), sp1)))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{
			{URL: server.URL, Verifier: rt.verifier},
			{URL: server.URL + "/aggregate", Verifier: rt.verifier, MinRefreshInterval: 3 * time.Hour, MaxRefreshInterval: 12 * time.Hour},
			{URL: server.URL + "/minimum", Verifier: rt.verifier, MinRefreshInterval: 8 * time.Hour, MaxRefreshInterval: 12 * time.Hour},
		},
		MinRefreshInterval: 5 * time.Minute,
		MaxRefreshInterval: 4 * time.Hour,
	})

	require.NoError(t, resolver.Refresh(context.Background()))

	status := resolver.Status()
	assert.Equal(t, 4*time.Hour, status[0].NextRefresh.Sub(rt.clock.Now()))
	assert.Equal(t, 450*time.Minute, status[1].NextRefresh.Sub(rt.clock.Now()))
	assert.Equal(t, 8*time.Hour, status[2].NextRefresh.Sub(rt.clock.Now()))
}

func TestMetadataResolverSourceOverridesTheJitter(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(7*24*time.Hour)+` cacheDuration="PT1H"`, sp1)))

	previous := saml.RandReader
	saml.RandReader = strings.NewReader(strings.Repeat("\xff", 64))

	t.Cleanup(func() { saml.RandReader = previous })

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{
			{URL: server.URL, Verifier: rt.verifier},
			{URL: server.URL + "/jitter", Verifier: rt.verifier, RefreshJitter: 0.5},
		},
	})

	require.NoError(t, resolver.Refresh(context.Background()))

	status := resolver.Status()
	assert.Equal(t, time.Hour, status[0].NextRefresh.Sub(rt.clock.Now()))

	interval := status[1].NextRefresh.Sub(rt.clock.Now())
	assert.True(t, interval >= 30*time.Minute && interval < 31*time.Minute, "%s", interval)

	saml.RandReader = strings.NewReader(strings.Repeat("\xff", 64))

	resolver = rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources:       []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier, RefreshJitter: -1}},
		RefreshJitter: 0.5,
	})

	require.NoError(t, resolver.Refresh(context.Background()))
	assert.Equal(t, time.Hour, resolver.Status()[0].NextRefresh.Sub(rt.clock.Now()))
}

func TestMetadataResolverSourceOverridesTheSize(t *testing.T) {
	rt := newResolverTest(t)

	body := signMetadataXML(t, testGroup(rt.in(time.Hour), sp1))
	server := newMetadataServer(t, body)
	path := filepath.Join(t.TempDir(), "metadata.xml")

	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))

	for _, source := range []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}, {File: path}} {
		larger, smaller := source, source
		larger.MaxSize = int64(len(body))
		smaller.MaxSize = int64(len(body)) - 1

		resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{larger}, MaxSize: int64(len(body)) - 1})

		assert.NoError(t, resolver.Refresh(context.Background()))
		isServed(t, resolver, sp1)

		resolver = rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{smaller}})

		assert.ErrorContains(t, resolver.Refresh(context.Background()), fmt.Sprintf("larger than %d bytes", len(body)-1))
		isNotExist(t, resolver, sp1)
	}
}

func TestMetadataResolverSourceOverridesTheFetchTimeout(t *testing.T) {
	rt := newResolverTest(t)

	server := httptest.NewTestServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	server.Start()

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier, FetchTimeout: 50 * time.Millisecond}},
	})

	assert.ErrorContains(t, resolver.Refresh(context.Background()), "deadline exceeded")
}

func TestMetadataResolverConcurrentUse(t *testing.T) {
	rt := newResolverTest(t)

	bodies := []string{
		signMetadataXML(t, testGroup(rt.in(time.Hour), sp1, sp2)),
		signMetadataXML(t, testGroup(rt.in(time.Hour), sp1, sp3)),
	}
	server := newMetadataServer(t, bodies[0])
	path := filepath.Join(t.TempDir(), "metadata.xml")

	require.NoError(t, os.WriteFile(path, []byte(testSPRoot("https://local.example.org", rt.in(time.Hour))), 0o600))

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources:            []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}, {File: path}},
		MinRefreshInterval: time.Millisecond,
		MaxRefreshInterval: time.Millisecond,
	})

	require.NoError(t, resolver.Refresh(context.Background()))
	require.NoError(t, resolver.Start(context.Background()))

	var wg sync.WaitGroup

	for range 8 {
		wg.Go(func() {
			for range 200 {
				metadata, err := resolver.GetServiceProvider(context.Background(), sp1)
				if err != nil || metadata.GetEntityID() != sp1 {
					assert.NoError(t, err, "sp1 must always be served")
				}

				_, _ = resolver.GetServiceProvider(context.Background(), sp2)
				_, _ = resolver.GetServiceProvider(context.Background(), "https://local.example.org")
				_ = resolver.Status()
			}
		})
	}

	for i := range 4 {
		wg.Go(func() {
			for j := range 10 {
				server.set(func(s *metadataServer) { s.body = bodies[(i+j)%2] })

				assert.NoError(t, resolver.Refresh(context.Background()))
			}
		})
	}

	wg.Go(func() {
		for range 50 {
			rt.clock.Advance(time.Millisecond)
			runtime.Gosched()
		}
	})

	wg.Wait()
	assert.NoError(t, resolver.Close())
}

func TestMetadataResolverLifecycle(t *testing.T) {
	rt := newResolverTest(t)

	server := newMetadataServer(t, signMetadataXML(t, testGroup(rt.in(time.Hour), sp1)))
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

	options := samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{
			{URL: server.URL, Verifier: rt.verifier},
			{URL: server.URL + "/second", Verifier: rt.verifier},
			{URL: server.URL + "/third", Verifier: rt.verifier},
		},
		HTTPClient: client,
	}

	goroutines := func() int {
		client.CloseIdleConnections()
		runtime.Gosched()

		return runtime.NumGoroutine()
	}

	before := goroutines()

	resolver := rt.resolver(options)

	require.NoError(t, resolver.Start(context.Background()))
	rt.waitTimers(3)
	assert.True(t, goroutines() >= before+3)

	assert.ErrorContains(t, resolver.Start(context.Background()), "already started")

	require.NoError(t, resolver.Close())
	require.NoError(t, resolver.Close())
	assertGoroutines(t, goroutines, before)

	assert.ErrorContains(t, resolver.Start(context.Background()), "closed")

	isServed(t, resolver, sp1)
	assert.NoError(t, resolver.Refresh(context.Background()))

	resolver = rt.resolver(options)

	ctx, cancel := context.WithCancel(context.Background())

	require.NoError(t, resolver.Start(ctx))
	rt.waitTimers(3)
	cancel()
	assertGoroutines(t, goroutines, before)
	require.NoError(t, resolver.Close())

	require.NoError(t, rt.resolver(options).Close())
}

func TestMetadataResolverCloseAbortsAFetch(t *testing.T) {
	rt := newResolverTest(t)

	started := make(chan struct{}, 1)
	server := httptest.NewTestServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		started <- struct{}{}

		<-r.Context().Done()
	}))
	server.Start()

	resolver := rt.resolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})

	require.NoError(t, resolver.Start(context.Background()))
	<-started

	closed := make(chan error, 1)

	go func() { closed <- resolver.Close() }()

	select {
	case err := <-closed:
		assert.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.Fail(t, "Close didn't return")
	}

	assert.ErrorContains(t, resolver.Status()[0].Err, "context canceled")
}

func TestNewServiceProviderMetadataResolverRefuses(t *testing.T) {
	verifier := newResolverTest(t).verifier

	testCases := []struct {
		name     string
		have     samlidp.ServiceProviderMetadataResolverOptions
		expected string
	}{
		{
			name:     "NoSources",
			expected: "no metadata sources",
		},
		{
			name:     "NeitherAURLNorAFile",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{}}},
			expected: "metadata source 0 must have either a URL or a File",
		},
		{
			name:     "AURLAndAFile",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{URL: "https://md.example.org/", File: "md.xml", Verifier: verifier}}},
			expected: "metadata source 0 must have either a URL or a File",
		},
		{
			name:     "AURLWithNoVerifier",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{URL: "https://md.example.org/"}}},
			expected: "metadata source https://md.example.org/ must have a Verifier, or set AllowUnsigned",
		},
		{
			name:     "AnUnsignedURLThatIsNotHTTPS",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{URL: "http://md.example.org/", AllowUnsigned: true}}},
			expected: "metadata source http://md.example.org/ must be an https URL to be used without a signature",
		},
		{
			name:     "AVerifierAndAllowUnsigned",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{URL: "https://md.example.org/", Verifier: verifier, AllowUnsigned: true}}},
			expected: "metadata source https://md.example.org/ has both a Verifier and AllowUnsigned",
		},
		{
			name:     "AVerifierWithNoCertificates",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{URL: "https://md.example.org/", Verifier: &saml.MetadataVerifier{Clock: testClock{}}}}},
			expected: "metadata source https://md.example.org/ has a Verifier with no certificates",
		},
		{
			name:     "AURLOfAnotherScheme",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{URL: "file:///etc/passwd", Verifier: verifier}}},
			expected: "metadata source file:///etc/passwd must be an absolute http or https URL",
		},
		{
			name:     "ARelativeURL",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{URL: "/metadata", Verifier: verifier}}},
			expected: "must be an absolute http or https URL",
		},
		{
			name:     "ANegativeMaxValidity",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml", MaxValidity: -time.Second}}},
			expected: "metadata source md.xml has a negative MaxValidity",
		},
		{
			name:     "TheSecondSource",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml"}, {}}},
			expected: "metadata source 1 must have either a URL or a File",
		},
		{
			name:     "AMinimumAboveTheMaximum",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml"}}, MinRefreshInterval: time.Hour, MaxRefreshInterval: time.Minute},
			expected: "MinRefreshInterval is longer than MaxRefreshInterval",
		},
		{
			name:     "ANegativeInterval",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml"}}, MinRefreshInterval: -time.Hour},
			expected: "must not be negative",
		},
		{
			name:     "AJitterOfOne",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml"}}, RefreshJitter: 1},
			expected: "RefreshJitter must be less than 1",
		},
		{
			name:     "ASourceWithANegativeInterval",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml", MaxRefreshInterval: -time.Hour}}},
			expected: "metadata source md.xml has a negative MinRefreshInterval, MaxRefreshInterval, FetchTimeout or MaxSize",
		},
		{
			name:     "ASourceWithANegativeTimeout",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml", FetchTimeout: -time.Second}}},
			expected: "metadata source md.xml has a negative MinRefreshInterval, MaxRefreshInterval, FetchTimeout or MaxSize",
		},
		{
			name:     "ASourceWithANegativeSize",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml", MaxSize: -1}}},
			expected: "metadata source md.xml has a negative MinRefreshInterval, MaxRefreshInterval, FetchTimeout or MaxSize",
		},
		{
			name:     "ASourceWithAJitterOfOne",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml", RefreshJitter: 1}}},
			expected: "metadata source md.xml has a RefreshJitter that is not less than 1",
		},
		{
			name:     "ASourceWithAMinimumAboveItsMaximum",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml", MinRefreshInterval: time.Hour, MaxRefreshInterval: time.Minute}}},
			expected: "metadata source md.xml has a MinRefreshInterval longer than its MaxRefreshInterval",
		},
		{
			name:     "ASourceWithAMaximumBelowTheMinimumOfTheResolver",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml", MaxRefreshInterval: time.Minute}}},
			expected: "metadata source md.xml has a MinRefreshInterval longer than its MaxRefreshInterval",
		},
		{
			name:     "ASourceWithAMinimumAboveTheMaximumOfTheResolver",
			have:     samlidp.ServiceProviderMetadataResolverOptions{Sources: []saml.MetadataSource{{File: "md.xml", MinRefreshInterval: 5 * time.Hour}}},
			expected: "metadata source md.xml has a MinRefreshInterval longer than its MaxRefreshInterval",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := samlidp.NewServiceProviderMetadataResolver(tc.have)
			assert.ErrorContains(t, err, tc.expected)
		})
	}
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

func (rt *resolverTest) resolver(opts samlidp.ServiceProviderMetadataResolverOptions) *samlidp.ServiceProviderMetadataResolver {
	rt.t.Helper()

	opts.Clock = rt.clock
	if opts.RefreshJitter == 0 {
		opts.RefreshJitter = -1
	}

	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{}
	}

	resolver, err := samlidp.NewServiceProviderMetadataResolver(opts)
	require.NoError(rt.t, err)

	rt.t.Cleanup(func() { assert.NoError(rt.t, resolver.Close()) })

	return resolver
}

func (rt *resolverTest) waitTimers(n int) {
	rt.t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	require.NoError(rt.t, rt.clock.BlockUntilContext(ctx, n))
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

	_, _ = w.Write([]byte(s.body))
}

func (s *metadataServer) set(f func(s *metadataServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f(s)
}

func (s *metadataServer) count() (hits, notModified int) { //nolint:unparam // The helper is as it is in the tests of package samlidp, which use all of it.
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.hits, s.notModified
}

func isNotExist(t *testing.T, resolver *samlidp.ServiceProviderMetadataResolver, entityID string) {
	t.Helper()

	_, err := resolver.GetServiceProvider(context.Background(), entityID)
	assert.True(t, errors.Is(err, os.ErrNotExist), "%s: %v", entityID, err)
}

func isServed(t *testing.T, resolver *samlidp.ServiceProviderMetadataResolver, entityID string) {
	t.Helper()

	metadata, err := resolver.GetServiceProvider(context.Background(), entityID)
	if assert.NoError(t, err, entityID) {
		assert.Equal(t, entityID, metadata.GetEntityID())
	}
}

func checkValidity(t *testing.T, resolver *samlidp.ServiceProviderMetadataResolver, expected string) {
	t.Helper()

	err := resolver.Refresh(context.Background())

	if expected == "" {
		assert.NoError(t, err)
		isServed(t, resolver, sp1)

		return
	}

	assert.ErrorContains(t, err, expected)
	isNotExist(t, resolver, sp1)
}

func assertGoroutines(t *testing.T, goroutines func() int, expected int) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for goroutines() > expected && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	assert.True(t, goroutines() <= expected, "%d goroutines, expected %d", goroutines(), expected)
}
