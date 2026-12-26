// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServiceProvidersVerifyAtTheirOwnTime(t *testing.T) {
	test, body := signedResponseForSP(t)
	issued := testNow()

	current, late := *cloneSP(&test.SP), *cloneSP(&test.SP)
	spConfig(&current).Clock = FixedClock(issued)
	spConfig(&late).Clock = FixedClock(issued.Add(time.Hour))

	assert.NoError(t, parseSignedResponse(&current, body))
	assert.ErrorContains(t, parseSignedResponse(&late, body), "expired")
	assert.NoError(t, parseSignedResponse(&current, body))
}

func TestServiceProviderChecksCertificatesAtItsOwnTime(t *testing.T) {
	test, body := signedResponseForSP(t)
	now := testNow()
	key := test.Config().SigningKeys[0].Signer

	useIdentityProviderKeys(&test.SP, certificateOfKey(t, key, now.Add(-time.Hour), now.Add(time.Minute)))

	current, late := *cloneSP(&test.SP), *cloneSP(&test.SP)
	spConfig(&current).Clock = FixedClock(now)
	spConfig(&current).IgnoreSigningCertificateValidityPeriod = false
	spConfig(&late).Clock = FixedClock(now.Add(time.Minute + time.Second))
	spConfig(&late).IgnoreSigningCertificateValidityPeriod = false

	assert.NoError(t, parseSignedResponse(&current, body))
	assert.ErrorContains(t, parseSignedResponse(&late, body), "Cert is not valid at this time")
}

func TestIdentityProvidersVerifyAtTheirOwnTime(t *testing.T) {
	test := signatureTestIDP(t)
	now := testNow()
	key := spConfig(&test.SP).Key
	u := signedRedirectURL(t, test)

	useServiceProviderCertificate(test, certificateOfKey(t, key, now.Add(-time.Hour), now.Add(time.Minute)))

	for name, tc := range map[string]struct {
		clock  Clock
		ignore bool
		err    string
	}{
		"current":             {clock: FixedClock(now)},
		"certificate expired": {clock: FixedClock(now.Add(time.Minute + time.Second)), err: "signature"},
		"request expired":     {clock: FixedClock(now.Add(time.Hour)), ignore: true, err: "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			at := *test
			at.Config().Clock = tc.clock
			at.Config().IgnoreSigningCertificateValidityPeriod = tc.ignore
			at.Store().ReplayStore = NewMemoryReplayStore(0)

			err := validateURL(t, &at, u.String())
			if tc.err == "" {
				assert.NoError(t, err)

				return
			}

			assert.ErrorContains(t, err, tc.err)
		})
	}
}

func TestProvidersIssueAtTheirOwnTime(t *testing.T) {
	test := signatureTestIDP(t)
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.FixedZone("", 3600))
	spConfig(&test.SP).Clock = FixedClock(at)
	test.Config().Clock = FixedClock(at)

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, HTTPRedirectBinding, HTTPPostBinding)
	require.NoError(t, err)

	assert.Equal(t, at.UTC(), request.IssueInstant.Time)
	assert.True(t, test.IDP.Metadata(context.Background()).ValidUntil.After(at))
}

func TestProviderWithoutAClockUsesTheTimeOfTheSystem(t *testing.T) {
	test := signatureTestIDP(t)
	spConfig(&test.SP).Clock = nil

	before := time.Now()

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), signatureTestSSOURL, HTTPRedirectBinding, HTTPPostBinding)
	require.NoError(t, err)

	assert.False(t, request.IssueInstant.Before(before.Add(-time.Second)))
	assert.False(t, request.IssueInstant.After(time.Now()))
}

func TestServiceProviderInThePastRefusesAReplay(t *testing.T) {
	for name, store := range map[string]ReplayStore{
		"default store": nil,
		"store with the clock of the provider": func() ReplayStore {
			store := NewMemoryReplayStore(0)
			store.Clock = testClock{}

			return store
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			test, body := signedResponseForSP(t)

			sp := ServiceProvider{Store: &ServiceProviderStore{
				IDPMetadata: spStore(&test.SP).IDPMetadata,
				ReplayStore: store,
			}, Config: &ServiceProviderConfig{
				Clock:                                  FixedClock(testNow()),
				Key:                                    spConfig(&test.SP).Key,
				Certificate:                            spConfig(&test.SP).Certificate,
				MetadataURL:                            spConfig(&test.SP).MetadataURL,
				AcsURL:                                 spConfig(&test.SP).AcsURL,
				IgnoreSigningCertificateValidityPeriod: true,
			}}

			_, err := sp.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&sp).AcsURL)
			require.NoError(t, privateError(err))

			_, err = sp.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&sp).AcsURL)
			assert.ErrorIs(t, err, ErrReplayed)
		})
	}
}

func TestIdentityProviderInThePastRefusesAReplay(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)
	idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: FixedClock(now), MetadataURL: mustParseURL("https://idp.example.com/metadata")}}

	check := func() error {
		return idp.checkReplay(context.Background(), replayKindAuthnRequest, "https://sp.example.com", "id-1", now.Add(time.Minute))
	}

	require.NoError(t, check())
	assert.ErrorIs(t, check(), ErrReplayed)
}

func TestDefaultArtifactStoreFollowsTheIdentityProvider(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)
	ctx := context.Background()
	idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: FixedClock(now)}}

	require.NoError(t, idp.artifactStore(ctx).SaveArtifact(ctx, "a", ArtifactEntry{Expires: now.Add(time.Minute)}))

	entry, err := idp.artifactStore(ctx).GetArtifact(ctx, "a")
	require.NoError(t, err)
	assert.NotNil(t, entry)

	idpConfig(idp).Clock = FixedClock(now.Add(time.Minute))

	entry, err = idp.artifactStore(ctx).GetArtifact(ctx, "a")
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Nil(t, entry)
}

func TestMaxIssueDelayIsSetForEachServiceProvider(t *testing.T) {
	test, body := signedResponseForSP(t)
	issued := testNow()

	short, long := *cloneSP(&test.SP), *cloneSP(&test.SP)
	spConfig(&short).MaxClockSkew, spConfig(&long).MaxClockSkew = -1, -1
	spConfig(&short).MaxIssueDelay = 30 * time.Second
	spConfig(&short).Clock, spConfig(&long).Clock = FixedClock(issued.Add(time.Minute)), FixedClock(issued.Add(time.Minute))

	assert.ErrorContains(t, parseSignedResponse(&short, body), "expired")
	assert.NoError(t, parseSignedResponse(&long, body))
}

func TestMaxIssueDelayIsSetForEachIdentityProvider(t *testing.T) {
	for name, tc := range map[string]struct {
		delay time.Duration
		age   time.Duration
		ok    bool
	}{
		"default, within":  {age: DefaultMaxIssueDelay - time.Second, ok: true},
		"default, after":   {age: DefaultMaxIssueDelay + time.Second},
		"shorter, after":   {delay: 10 * time.Second, age: 20 * time.Second},
		"longer, within":   {delay: 10 * time.Minute, age: 9 * time.Minute, ok: true},
		"negative refuses": {delay: -time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().MaxClockSkew = -1
			test.Config().MaxIssueDelay = tc.delay

			_, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow().Add(-tc.age), hardeningIssuer))
			if tc.ok {
				assert.NoError(t, err)

				return
			}

			assert.Error(t, err)
		})
	}
}

func TestMetadataVerifierVerifiesAtItsOwnTime(t *testing.T) {
	test, verifier := metadataSigningTest(t)
	key := test.Config().SigningKeys[0].Signer
	now := testNow()

	signed, err := test.IDP.SignedMetadata(context.Background())
	require.NoError(t, err)

	verifier.Certificates = append(verifier.Certificates[:0], certificateOfKey(t, key, now.Add(-time.Hour), now.Add(time.Hour)))

	verifier.Clock = FixedClock(now)
	_, err = verifier.Verify(signed)
	assert.NoError(t, err)

	verifier.Clock = FixedClock(now.Add(2 * time.Hour))
	_, err = verifier.Verify(signed)
	assert.ErrorContains(t, err, "Cert is not valid at this time")

	_, err = ParseIdentityProviderMetadata(signed, IdentityProviderMetadataOptions{
		Clock:    FixedClock(now),
		Verifier: &MetadataVerifier{Certificates: verifier.Certificates},
	})
	assert.NoError(t, err)
}

func TestMetadataResolverGivesItsClockToItsVerifier(t *testing.T) {
	rt := newResolverTest(t)
	key, _ := negotiationKey()
	now := rt.clock.Now()
	rt.verifier.Clock = nil
	rt.verifier.Certificates = append(rt.verifier.Certificates[:0], certificateOfKey(t, key, now.Add(-time.Hour), now.Add(time.Hour)))

	path := filepath.Join(t.TempDir(), "metadata.xml")
	require.NoError(t, os.WriteFile(path, []byte(signMetadataXML(t, testSPRoot(sp1, rt.in(48*time.Hour)))), 0o600))

	source := MetadataSource{File: path, Verifier: rt.verifier}

	resolver := rt.resolver(ServiceProviderMetadataResolverOptions{Sources: []MetadataSource{source}})
	assert.NoError(t, resolver.Refresh(context.Background()))

	rt.clock.Advance(2 * time.Hour)

	resolver = rt.resolver(ServiceProviderMetadataResolverOptions{Sources: []MetadataSource{source}})
	assert.ErrorContains(t, resolver.Refresh(context.Background()), "Cert is not valid at this time")
	assert.Nil(t, rt.verifier.Clock)
}

func TestEventsHaveTheTimeOfTheProvider(t *testing.T) {
	test := signatureTestIDP(t)
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	test.Config().Clock = FixedClock(at)

	test.IDP.ServeSSO(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, signatureTestSSOURL, nil))

	events := test.Events.Events()
	require.NotEmpty(t, events)
	assert.Equal(t, at, events[0].Time)
}
