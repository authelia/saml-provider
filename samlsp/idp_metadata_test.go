// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/publicnet"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlidp"
)

func TestServiceProviderRefusesExpiredIDPMetadata(t *testing.T) {
	testCases := []struct {
		name           string
		haveValidUntil time.Duration
		haveSkew       time.Duration
		expected       bool
	}{
		{name: "Valid", haveValidUntil: time.Hour},
		{name: "WithinTheClockSkew", haveValidUntil: -timeutil.DefaultMaxClockSkew + time.Second},
		{name: "AtTheClockSkew", haveValidUntil: -timeutil.DefaultMaxClockSkew, expected: true},
		{name: "ExpiredForAnHour", haveValidUntil: -time.Hour, expected: true},
		{name: "WithNoSkew", haveValidUntil: -time.Second, haveSkew: -1, expected: true},
		{name: "WithinASkewOfAnHour", haveValidUntil: -time.Minute * 59, haveSkew: time.Hour},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newExpiringIDPTest(t)
			test.metadata.ValidUntil = saml.RelaxedTime{Time: test.now.Add(tc.haveValidUntil)}
			spConfig(&test.sp).MaxClockSkew = tc.haveSkew

			_, requestErr := spRedirectAuthenticationRequest(context.Background(), &test.sp, "")
			_, logoutErr := test.sp.MakeLogoutRequest(context.Background(), "https://idp.example.org/slo", "alice")

			if !tc.expected {
				assert.NoError(t, test.validate())
				assert.NoError(t, requestErr)
				assert.NoError(t, logoutErr)
				assert.Equal(t, "https://idp.example.org/sso", test.sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))
				assert.Equal(t, "https://idp.example.org/slo", test.sp.GetSLOBindingLocation(context.Background(), saml.HTTPRedirectBinding))

				return
			}

			assert.ErrorContains(t, test.validate(), "expired")
			assert.ErrorContains(t, requestErr, "expired")
			assert.ErrorContains(t, logoutErr, "expired")
			assert.Empty(t, test.sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))
			assert.Empty(t, test.sp.GetSLOBindingLocation(context.Background(), saml.HTTPRedirectBinding))

			_, err := test.sp.ParseXMLResponse(context.Background(), []byte("<Response/>"), nil, spConfig(&test.sp).AcsURL)
			assert.ErrorIs(t, err, saml.ErrIDPMetadataExpired)
		})
	}
}

func TestServiceProviderLeavesOutAnExpiredIDPRole(t *testing.T) {
	test := newExpiringIDPTest(t)
	past := saml.RelaxedTime{Time: test.now.Add(-time.Hour)}

	other := saml.IDPSSODescriptor{SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.org/next"}}}
	test.metadata.IDPSSODescriptors = append(test.metadata.IDPSSODescriptors, other)
	test.metadata.IDPSSODescriptors[0].ValidUntil = past

	assert.Equal(t, "https://idp.example.org/next", test.sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))
	assert.Error(t, test.validate(), "the key of the expired role must not verify")
	assert.Len(t, test.metadata.IDPSSODescriptors, 2, "the metadata of the application must not be changed")

	test.metadata.IDPSSODescriptors[1].ValidUntil = past

	assert.Empty(t, test.sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))
	assert.ErrorContains(t, test.validate(), "expired")
}

func TestServiceProviderAllowExpiredIDPMetadata(t *testing.T) {
	test := newExpiringIDPTest(t)
	past := saml.RelaxedTime{Time: test.now.Add(-time.Hour)}
	test.metadata.ValidUntil = past
	test.metadata.IDPSSODescriptors[0].ValidUntil = past

	_, err := test.sp.CurrentIDPMetadata(context.Background())
	assert.ErrorIs(t, err, saml.ErrIDPMetadataExpired)

	spConfig(&test.sp).AllowExpiredIDPMetadata = true

	assert.NoError(t, test.validate())
	assert.Equal(t, "https://idp.example.org/sso", test.sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))
}

func TestServiceProviderRefusesExpiredIDPMetadataWithAConfiguredCertificate(t *testing.T) {
	test := newExpiringIDPTest(t)
	data := test.metadata.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data
	spConfig(&test.sp).IDPCertificate = &data

	require.NoError(t, test.validate())

	test.metadata.ValidUntil = saml.RelaxedTime{Time: test.now.Add(-time.Hour)}

	assert.ErrorIs(t, test.validate(), saml.ErrIDPMetadataExpired)
}

func TestServiceProviderIDPMetadataProvider(t *testing.T) {
	test := newExpiringIDPTest(t)
	current, providerErr := test.metadata, error(nil)

	spStore(&test.sp).IDPMetadata = &saml.EntityDescriptor{EntityID: "https://other.example.org"}
	spStore(&test.sp).IDPMetadataProvider = idpMetadataProviderFunc(func() (*saml.EntityDescriptor, error) { return current, providerErr })

	assert.NoError(t, test.validate())

	expired := *test.metadata
	expired.ValidUntil = saml.RelaxedTime{Time: test.now.Add(-time.Hour)}
	current = &expired

	assert.ErrorIs(t, test.validate(), saml.ErrIDPMetadataExpired, "expiry is enforced whatever the provider does about it")

	current, providerErr = nil, errors.New("nothing was loaded")

	assert.ErrorContains(t, test.validate(), "nothing was loaded")
	assert.Empty(t, test.sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))

	providerErr = nil

	assert.Error(t, test.validate(), "a provider that returns nothing")
}

func TestParseIdentityProviderMetadataChoosesTheEntity(t *testing.T) {
	newResolverTest(t)

	two := testGroupOf("", testSPEntity(sp1), testIDP(idp1, ""), testGroupOf("", testIDP(idp2, "")))

	longest := idp1 + strings.Repeat("é", maxIDPEntityIDLength-len(idp1))

	testCases := []struct {
		name           string
		data, entityID string
		expected, err  string
	}{
		{name: "AnEntity", data: testIDP(idp1, ""), expected: idp1},
		{name: "AnEntityByItsID", data: testIDP(idp1, ""), entityID: idp1, expected: idp1},
		{name: "AnEntityThatIsntTheOne", data: testIDP(idp1, ""), entityID: idp2, err: "no identity provider " + `"` + idp2 + `"`},
		{name: "AnEntityThatIsAServiceProvider", data: testSPRoot(sp1, ""), err: "no identity provider"},
		{name: "AServiceProviderByItsID", data: testGroupOf("", testSPEntity(sp1), testIDP(idp1, "")), entityID: sp1, err: "no identity provider"},
		{name: "TheOnlyOneOfAGroup", data: testGroupOf("", testSPEntity(sp1), testIDP(idp1, "")), expected: idp1},
		{name: "TheOnlyOneInAGroupWithin", data: testGroupOf("", testSPEntity(sp1), testGroupOf("", testIDP(idp1, ""))), expected: idp1},
		{name: "Several", data: two, err: "entity ID"},
		{name: "TheFirstOfSeveralByItsID", data: two, entityID: idp1, expected: idp1},
		{name: "OneInAGroupWithinByItsID", data: two, entityID: idp2, expected: idp2},
		{name: "TheSameEntityIDTwice", data: testGroupOf("", testIDP(idp1, ""), testGroupOf("", testIDP(idp1, ""))), entityID: idp1, err: "more than one"},
		{name: "None", data: testGroupOf("", testSPEntity(sp1)), err: "no identity provider"},
		{name: "WithoutAnEntityID", data: strings.Replace(testIDP(idp1, ""), `entityID="`+idp1+`"`, ``, 1), err: "has no entityID"},
		{name: "WithABlankEntityID", data: strings.Replace(testIDP(idp1, ""), `entityID="`+idp1+`"`, `entityID=" "`, 1), err: "has no entityID"},
		{name: "WithTheLongestEntityID", data: testIDP(longest, ""), expected: longest},
		{name: "WithALongerEntityID", data: testIDP(longest+"é", ""), err: "longer than 1024 characters"},
		{name: "AnotherWithoutAnEntityID", data: testGroupOf("", strings.Replace(testIDP(idp1, ""), `entityID="`+idp1+`"`, ``, 1), testIDP(idp1, "")), entityID: idp1, expected: idp1},
		{name: "AnElementInAnotherNamespace", data: `<EntityDescriptor entityID="x"/>`, err: "expected element type"},
		{name: "AnEntityIDIsComparedExactly", data: two, entityID: idp1 + "/", err: "no identity provider"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata, err := ParseIdentityProviderMetadata([]byte(tc.data), IdentityProviderMetadataOptions{Clock: testClock{}, EntityID: tc.entityID})
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				assert.Nil(t, metadata)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, metadata.EntityID)
		})
	}
}

// SAMLMeta §2.2.1.
func TestServiceProviderRefusesMetadataWithALongEntityID(t *testing.T) {
	test := newExpiringIDPTest(t)
	test.metadata.EntityID = "https://idp.example.com/" + strings.Repeat("a", maxIDPEntityIDLength)

	for _, allowExpired := range []bool{false, true} {
		spConfig(&test.sp).AllowExpiredIDPMetadata = allowExpired

		_, err := test.sp.CurrentIDPMetadata(t.Context())
		require.ErrorIs(t, err, errIDPEntityIDTooLong)
		assert.NotContains(t, err.Error(), "aaaa")
		assert.ErrorIs(t, test.validate(), errIDPEntityIDTooLong)
	}
}

// SAMLMeta §2.3.2.
func TestServiceProviderRefusesMetadataWithoutAnEntityID(t *testing.T) {
	testCases := []struct {
		name         string
		have         string
		allowExpired bool
	}{
		{name: "Empty"},
		{name: "Blank", have: " \n"},
		{name: "EmptyWithExpiredMetadataAllowed", allowExpired: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newExpiringIDPTest(t)
			spConfig(&test.sp).AllowExpiredIDPMetadata = tc.allowExpired
			test.metadata.EntityID = tc.have

			_, err := test.sp.CurrentIDPMetadata(t.Context())
			require.ErrorIs(t, err, errNoIDPEntityID)
			assert.ErrorIs(t, test.validate(), errNoIDPEntityID)

			assert.Empty(t, test.sp.GetSSOBindingLocation(t.Context(), saml.HTTPRedirectBinding))
		})
	}
}

func TestParseIdentityProviderMetadataValidity(t *testing.T) {
	rt := newResolverTest(t)

	testCases := []struct {
		name        string
		data        string
		maxValidity time.Duration
		expected    time.Duration
		err         string
	}{
		{name: "None", data: testIDP(idp1, "")},
		{name: "OfTheEntity", data: testIDP(idp1, rt.in(time.Hour)), expected: time.Hour},
		{name: "OfTheGroup", data: testGroupOf(rt.in(time.Hour), testIDP(idp1, "")), expected: time.Hour},
		{name: "OfTheOuterGroup", data: testGroupOf(rt.in(time.Hour), testGroupOf(rt.in(2*time.Hour), testIDP(idp1, rt.in(3*time.Hour)))), expected: time.Hour},
		{name: "OfTheInnerGroup", data: testGroupOf(rt.in(3*time.Hour), testGroupOf(rt.in(time.Hour), testIDP(idp1, ""))), expected: time.Hour},
		{name: "ExpiredEntity", data: testIDP(idp1, rt.in(-time.Hour)), err: "expired"},
		{name: "ExpiredGroup", data: testGroupOf(rt.in(-time.Hour), testIDP(idp1, rt.in(time.Hour))), err: "expired"},
		{name: "ExpiredEntityInAGroup", data: testGroupOf(rt.in(time.Hour), testIDP(idp1, rt.in(-time.Hour))), err: "expired"},
		{name: "ExpiredRole", data: `<md:EntityDescriptor` + resolverTestNamespace + ` entityID="` + idp1 + `">` + testIDPRole(idp1, rt.in(-time.Hour)) + `</md:EntityDescriptor>`, err: "expired"},
		{name: "WithinTheClockSkew", data: testIDP(idp1, rt.in(-time.Minute)), expected: -time.Minute},
		{name: "FarAhead", data: testIDP(idp1, ` validUntil="9999-12-31T23:59:59Z"`), expected: -1},
		{name: "LimitNone", data: testIDP(idp1, ""), maxValidity: time.Hour, err: "no validUntil"},
		{name: "LimitNoneAtTheRoot", data: testGroupOf("", testIDP(idp1, rt.in(time.Minute))), maxValidity: time.Hour, err: "no validUntil"},
		{name: "LimitWithin", data: testIDP(idp1, rt.in(time.Hour)), maxValidity: time.Hour, expected: time.Hour},
		{name: "LimitBeyond", data: testIDP(idp1, rt.in(2*time.Hour)), maxValidity: time.Hour, err: "valid for longer"},
		{name: "ALimitThatIsNegative", data: testIDP(idp1, ""), maxValidity: -1, err: "negative"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata, err := ParseIdentityProviderMetadata([]byte(tc.data), IdentityProviderMetadataOptions{Clock: testClock{}, MaxValidity: tc.maxValidity})
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				assert.Nil(t, metadata)

				return
			}

			require.NoError(t, err)

			switch tc.expected {
			case -1:
				assert.Equal(t, 9999, metadata.ValidUntil.Year())
			case 0:
				assert.True(t, metadata.ValidUntil.IsZero())
			default:
				assert.True(t, metadata.ValidUntil.Equal(rt.clock.Now().Add(tc.expected)), metadata.ValidUntil)
			}
		})
	}
}

func TestParseIdentityProviderMetadataCacheDuration(t *testing.T) {
	newResolverTest(t)

	data := testGroupOf(` cacheDuration="PT2H"`, testGroupOf(` cacheDuration="PT1H"`, testIDP(idp1, ` cacheDuration="PT3H"`)))

	metadata, err := ParseIdentityProviderMetadata([]byte(data), IdentityProviderMetadataOptions{Clock: testClock{}})
	require.NoError(t, err)
	assert.Equal(t, saml.XSDDuration("PT1H"), metadata.CacheDuration)
}

func TestParseIdentityProviderMetadataSignature(t *testing.T) {
	rt := newResolverTest(t)
	options := IdentityProviderMetadataOptions{Clock: testClock{}, EntityID: idp1, Verifier: rt.verifier}
	signed := signMetadataXML(t, testIDP(idp1, rt.in(time.Hour)))

	metadata, err := ParseIdentityProviderMetadata([]byte(signed), options)
	require.NoError(t, err)
	assert.Equal(t, idp1, metadata.EntityID)

	testCases := []struct {
		name string
		have string
	}{
		{name: "Unsigned", have: testIDP(idp1, rt.in(time.Hour))},
		{name: "WrappedInAGroupThatIsntSigned", have: testGroupOf(` ID="g"`, testIDP(idp2, ""), signed)},
		{name: "SignedAndExpired", have: signMetadataXML(t, testIDP(idp1, rt.in(-time.Hour)))},
		{name: "Changed", have: string(slices.Concat([]byte(signed[:len(signed)-len("</md:EntityDescriptor>")]), []byte(testIDPRole(idp2, "")+"</md:EntityDescriptor>")))},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata, err := ParseIdentityProviderMetadata([]byte(tc.have), options)
			assert.Error(t, err)
			assert.Nil(t, metadata)
		})
	}

	late := signMetadataXML(t, testIDP(idp1, rt.in(-10*time.Minute)))
	options.MaxClockSkew = time.Hour
	_, err = ParseIdentityProviderMetadata([]byte(late), options)
	assert.NoError(t, err)
	assert.Zero(t, rt.verifier.MaxClockSkew, "the verifier belongs to the caller")
}

func TestIdentityProviderMetadataResolverRefreshes(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testIDP(idp1, rt.in(48*time.Hour)+` cacheDuration="PT1H"`)))
	resolver := rt.idpResolver(IdentityProviderMetadataResolverOptions{URL: server.URL, EntityID: idp1, Verifier: rt.verifier})

	_, err := resolver.IdentityProviderMetadata()
	assert.ErrorContains(t, err, "not been loaded")

	require.NoError(t, resolver.Refresh(t.Context()))

	sp := Provider{Store: &Store{IDPMetadataProvider: resolver}, Config: &Config{Clock: testClock{}}}
	assert.Equal(t, idp1+"/sso", sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))
	assert.True(t, resolver.Status().NextRefresh.Equal(rt.clock.Now().Add(time.Hour)))

	require.NoError(t, resolver.Start(t.Context()))
	rt.waitTimers(1)

	server.set(func(s *metadataServer) {
		s.body = signMetadataXML(t, strings.ReplaceAll(testIDP(idp1, rt.in(72*time.Hour)+` cacheDuration="PT1H"`), idp1+"/sso", idp1+"/new"))
	})
	rt.clock.Advance(time.Hour)
	rt.waitTimers(1)

	assert.Equal(t, idp1+"/new", sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))
}

func TestSignedIdentityProviderMetadataNeedsAnEntityID(t *testing.T) {
	rt := newResolverTest(t)
	other := signMetadataXML(t, testIDP(idp2, rt.in(time.Hour)))
	server := newMetadataServer(t, other)

	_, err := ParseIdentityProviderMetadata([]byte(other), IdentityProviderMetadataOptions{Clock: testClock{}, Verifier: rt.verifier})
	require.ErrorIs(t, err, errVerifierWithoutEntityID)

	_, err = ParseIdentityProviderMetadata([]byte(other), IdentityProviderMetadataOptions{Clock: testClock{}, EntityID: idp1, Verifier: rt.verifier})
	require.ErrorContains(t, err, "no identity provider")

	for _, options := range []IdentityProviderMetadataResolverOptions{{URL: server.URL}, {File: "metadata.xml"}} {
		options.Verifier = rt.verifier

		_, err = NewIdentityProviderMetadataResolver(options)
		require.ErrorIs(t, err, errVerifierWithoutEntityID)
	}

	resolver := rt.idpResolver(IdentityProviderMetadataResolverOptions{URL: server.URL, EntityID: idp1, Verifier: rt.verifier})
	require.ErrorContains(t, resolver.Refresh(t.Context()), "no identity provider")
}

func TestIdentityProviderMetadataResolverReportsTheSourceOfAFailedRefresh(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testIDP(idp1, rt.in(48*time.Hour)+` cacheDuration="PT1H"`)))
	observer := &saml.RecordingObserver{}
	resolver := rt.idpResolver(IdentityProviderMetadataResolverOptions{URL: server.URL, EntityID: idp1, Verifier: rt.verifier, Observer: observer})

	require.NoError(t, resolver.Start(t.Context()))
	rt.waitTimers(1)

	server.set(func(s *metadataServer) { s.status = http.StatusBadGateway })
	rt.clock.Advance(time.Hour)
	rt.waitTimers(1)

	events := observer.Events()
	require.Len(t, events, 1)
	assert.Equal(t, saml.EventMetadataRefresh, events[0].Kind)
	assert.Equal(t, server.URL, events[0].MetadataSource)
	assert.Empty(t, events[0].ServiceProvider)
	assert.False(t, events[0].Verified)
}

func TestIdentityProviderMetadataResolverFailure(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testIDP(idp1, rt.in(time.Hour))))
	resolver := rt.idpResolver(IdentityProviderMetadataResolverOptions{URL: server.URL, EntityID: idp1, Verifier: rt.verifier})
	sp := Provider{Store: &Store{IDPMetadataProvider: resolver}, Config: &Config{Clock: testClock{}}}

	require.NoError(t, resolver.Refresh(t.Context()))

	server.set(func(s *metadataServer) { s.body = testIDP(idp2, rt.in(48*time.Hour)) })
	assert.ErrorContains(t, resolver.Refresh(t.Context()), "not signed")
	assert.Equal(t, idp1+"/sso", sp.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding))

	rt.clock.Advance(time.Hour + timeutil.DefaultMaxClockSkew)
	require.Error(t, resolver.Refresh(t.Context()))

	_, err := sp.CurrentIDPMetadata(context.Background())
	assert.ErrorIs(t, err, saml.ErrIDPMetadataExpired)

	spConfig(&sp).AllowExpiredIDPMetadata = true

	metadata, err := sp.CurrentIDPMetadata(context.Background())
	require.NoError(t, err)
	assert.Equal(t, idp1, metadata.EntityID)
}

func TestIdentityProviderMetadataResolverSchedule(t *testing.T) {
	rt := newResolverTest(t)

	testCases := []struct {
		name string
		have string
	}{
		{name: "EntityInAGroup", have: testGroupOf(rt.in(48*time.Hour), testIDP(idp1, rt.in(time.Hour)))},
		{name: "Role", have: `<md:EntityDescriptor` + resolverTestNamespace + ` entityID="` + idp1 + `">` + testIDPRole(idp1, rt.in(time.Hour)) + testIDPRole(idp1, rt.in(-time.Hour)) + `</md:EntityDescriptor>`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.have)) }))
			server.StartTLS()

			resolver := rt.idpResolver(IdentityProviderMetadataResolverOptions{URL: server.URL, HTTPClient: server.Client()})
			require.NoError(t, resolver.Refresh(t.Context()))
			assert.Equal(t, 45*time.Minute, resolver.Status().NextRefresh.Sub(rt.clock.Now()))
		})
	}
}

func TestIdentityProviderMetadataResolverUnsigned(t *testing.T) {
	rt := newResolverTest(t)

	_, err := NewIdentityProviderMetadataResolver(IdentityProviderMetadataResolverOptions{URL: "http://idp.example.org/metadata"})
	assert.ErrorContains(t, err, "https")

	plain := newMetadataServer(t, testIDP(idp1, ""))
	redirect := httptest.NewTestServer(t, http.RedirectHandler(plain.URL, http.StatusFound))
	redirect.StartTLS()

	resolver := rt.idpResolver(IdentityProviderMetadataResolverOptions{URL: redirect.URL, HTTPClient: redirect.Client()})
	assert.ErrorContains(t, resolver.Refresh(t.Context()), "not https")

	hits, _ := plain.count()
	assert.Zero(t, hits)
}

func TestMetadataDefaultClientOnlyConnectsToPublicAddresses(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, "")

	idp, err := NewIdentityProviderMetadataResolver(IdentityProviderMetadataResolverOptions{URL: server.URL, EntityID: idp1, Verifier: rt.verifier})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, idp.Close()) })
	require.ErrorIs(t, idp.Refresh(t.Context()), publicnet.ErrNotPublic)

	sps, err := samlidp.NewServiceProviderMetadataResolver(samlidp.ServiceProviderMetadataResolverOptions{
		Sources: []saml.MetadataSource{{URL: server.URL, Verifier: rt.verifier}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, sps.Close()) })
	require.ErrorIs(t, sps.Refresh(t.Context()), publicnet.ErrNotPublic)

	query, err := samlidp.NewServiceProviderMetadataQuery(samlidp.ServiceProviderMetadataQueryOptions{URL: server.URL + "/", Verifier: rt.verifier})
	require.NoError(t, err)

	_, err = query.GetServiceProvider(t.Context(), sp1)
	require.ErrorIs(t, err, publicnet.ErrNotPublic)

	assert.Zero(t, server.hits)
}

func TestNewIdentityProviderMetadataResolverRefuses(t *testing.T) {
	testCases := []struct {
		name string
		have IdentityProviderMetadataResolverOptions
	}{
		{name: "NoSource", have: IdentityProviderMetadataResolverOptions{}},
		{name: "TwoSources", have: IdentityProviderMetadataResolverOptions{URL: idp1, File: "metadata.xml"}},
		{name: "VerifierWithNoKeys", have: IdentityProviderMetadataResolverOptions{URL: idp1, EntityID: idp1, Verifier: &saml.MetadataVerifier{Clock: testClock{}}}},
		{name: "MaxValidityIsNegative", have: IdentityProviderMetadataResolverOptions{URL: idp1, MaxValidity: -1}},
		{name: "MinRefreshIntervalIsLong", have: IdentityProviderMetadataResolverOptions{URL: idp1, MinRefreshInterval: 24 * time.Hour}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewIdentityProviderMetadataResolver(tc.have)
			assert.Error(t, err)
		})
	}
}

func TestParseIdentityProviderMetadataOfThisIdentityProvider(t *testing.T) {
	test, verifier := metadataSigningTest(t)

	data, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)

	var expected saml.EntityDescriptor
	require.NoError(t, xml.Unmarshal(data, &expected))

	metadata, err := ParseIdentityProviderMetadata(data, IdentityProviderMetadataOptions{
		Clock:       testClock{},
		EntityID:    expected.EntityID,
		Verifier:    verifier,
		MaxValidity: saml.DefaultValidDuration,
	})
	require.NoError(t, err)
	assert.Equal(t, expected.EntityID, metadata.EntityID)
}

func TestIdentityProviderMetadataResolverCacheDurationOfZero(t *testing.T) {
	rt := newResolverTest(t)
	server := newMetadataServer(t, signMetadataXML(t, testIDP(idp1, rt.in(48*time.Hour)+` cacheDuration="PT0S"`)))

	resolver := rt.idpResolver(IdentityProviderMetadataResolverOptions{URL: server.URL, EntityID: idp1, Verifier: rt.verifier})
	require.NoError(t, resolver.Refresh(t.Context()))
	assert.Equal(t, saml.DefaultMetadataMinRefreshInterval, resolver.Status().NextRefresh.Sub(rt.clock.Now()))
}

type expiringIDPTest struct {
	sp       Provider
	metadata *saml.EntityDescriptor
	response string
	now      time.Time
}

func newExpiringIDPTest(t *testing.T) *expiringIDPTest {
	t.Helper()

	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)

	setTestNow(t, now)

	key, cert := negotiationKey()

	metadata := &saml.EntityDescriptor{
		EntityID: "https://idp.example.org",
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			KeyDescriptors: []saml.KeyDescriptor{{
				Use:     "signing",
				KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(cert.Raw)}}}},
			}},
			SingleLogoutServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.org/slo"}},
			SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.org/sso"}},
		}},
	}

	test := &expiringIDPTest{metadata: metadata, now: now}
	test.sp = Provider{Store: &Store{
		IDPMetadata: metadata,
	}, Config: &Config{
		Clock:       testClock{},
		Key:         key,
		Certificate: cert,
		MetadataURL: mustParseURL("https://sp.example.org/saml/metadata"),
		AcsURL:      mustParseURL("https://sp.example.org/saml/acs"),
		SloURL:      mustParseURL("https://sp.example.org/saml/slo"),
	}}

	response := saml.LogoutResponse{
		ID:           "id-response",
		InResponseTo: "id-request",
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: now},
		Destination:  spConfig(&test.sp).SloURL.String(),
		Issuer:       &saml.Issuer{Value: metadata.EntityID},
		Status:       saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
	}

	signer := Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, Key: key, Certificate: cert, SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}}
	require.NoError(t, signer.SignLogoutResponse(context.Background(), &response))

	buf, err := samlcore.ElementToBytes(response.Element())
	require.NoError(t, err)

	test.response = base64.StdEncoding.EncodeToString(buf)

	return test
}

func (test *expiringIDPTest) validate() error {
	err := test.sp.ValidateLogoutResponseForm(context.Background(), test.response, []string{"id-request"})

	if invalid, ok := errors.AsType[*InvalidResponseError](err); ok {
		return invalid.PrivateErr
	}

	return err
}

type idpMetadataProviderFunc func() (*saml.EntityDescriptor, error)

func (f idpMetadataProviderFunc) IdentityProviderMetadata() (*saml.EntityDescriptor, error) {
	return f()
}

func testIDPRole(entityID, attrs string) string {
	return `<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"` + attrs + `>` +
		`<md:SingleSignOnService Binding="` + saml.HTTPRedirectBinding + `" Location="` + entityID + `/sso"/></md:IDPSSODescriptor>`
}

func testIDP(entityID, attrs string) string {
	return `<md:EntityDescriptor` + resolverTestNamespace + ` ID="e" entityID="` + entityID + `"` + attrs + `>` + testIDPRole(entityID, "") + `</md:EntityDescriptor>`
}

func testGroupOf(attrs string, children ...string) string {
	out := `<md:EntitiesDescriptor` + resolverTestNamespace + attrs + `>`
	for _, child := range children {
		out += child
	}

	return out + `</md:EntitiesDescriptor>`
}

func (rt *resolverTest) idpResolver(opts IdentityProviderMetadataResolverOptions) *IdentityProviderMetadataResolver {
	rt.t.Helper()

	opts.Clock = rt.clock
	opts.RefreshJitter = -1

	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{}
	}

	resolver, err := NewIdentityProviderMetadataResolver(opts)
	require.NoError(rt.t, err)

	rt.t.Cleanup(func() { assert.NoError(rt.t, resolver.Close()) })

	return resolver
}
