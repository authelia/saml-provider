// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	dsig "authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestSPResolvesAnArtifactAtTheEndpointOfItsIndex(t *testing.T) {
	sp, transport := artifactSP(t)

	_, err := resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 7, 1))
	require.ErrorContains(t, privateError(err), "request recorded")
	require.Len(t, transport.requests, 1)

	req := transport.requests[0]
	assert.Equal(t, "https://idp.example.com/seven", req.URL.String())
	assert.Equal(t, `"http://www.oasis-open.org/committees/security"`, req.Header.Get("SOAPAction"))
	assert.Equal(t, "no-cache, no-store", req.Header.Get("Cache-Control"))
	assert.Equal(t, "no-cache", req.Header.Get("Pragma"))

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(transport.bodies[0]))

	resolve := doc.FindElement("./Envelope/Body/ArtifactResolve")
	require.NotNil(t, resolve)
	assert.Equal(t, "https://idp.example.com/seven", resolve.SelectAttrValue("Destination", ""))
	assert.Equal(t, artifactFor(spStore(sp).IDPMetadata, 7, 1), resolve.FindElement("./Artifact").Text())
}

func TestSPRefusesAnArtifactWithoutContactingTheIDP(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(sp *Provider) string
		expected string
	}{
		{
			"NotAnArtifact",
			func(*Provider) string { return "http://169.254.169.254/latest/meta-data/" }, "44 bytes of base64",
		},
		{
			"Markup",
			func(*Provider) string { return "</samlp:Artifact><samlp:Artifact>forged" }, "44 bytes of base64",
		},
		{
			"AnotherType",
			func(sp *Provider) string { return "AAEA" + artifactFor(spStore(sp).IDPMetadata, 0, 1)[4:] }, "type 0x0004",
		},
		{
			"AnotherIssuer",
			func(*Provider) string {
				return artifactFor(&saml.EntityDescriptor{EntityID: "https://other.example.com/"}, 0, 1)
			}, "SourceID",
		},
		{
			"UnknownIndex",
			func(sp *Provider) string { return artifactFor(spStore(sp).IDPMetadata, 1, 1) }, "index 1",
		},
		{
			"EndpointOfAnotherBinding",
			func(sp *Provider) string { return artifactFor(spStore(sp).IDPMetadata, 3, 1) }, "index 3",
		},
		{
			"PlainHTTPEndpoint",
			func(sp *Provider) string { return artifactFor(spStore(sp).IDPMetadata, 4, 1) }, "not https",
		},
		{
			"EndpointWithoutALocation",
			func(sp *Provider) string { return artifactFor(spStore(sp).IDPMetadata, 5, 1) }, "not https",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, transport := artifactSP(t)
			store := newRecordingReplayStore()
			spStore(sp).ReplayStore = store

			_, err := resolveArtifact(t, sp, tc.have(sp))
			require.ErrorContains(t, privateError(err), tc.expected)
			assert.Empty(t, transport.requests)
			assert.Equal(t, 0, store.calls())
		})
	}
}

func TestSPResolvesAnArtifactOverHTTP(t *testing.T) {
	testCases := []struct {
		name         string
		haveLocation string
		haveAllow    bool
		expected     bool
	}{
		{"Loopback", "http://127.0.0.1:8080/artifact", false, true},
		{"OtherHost", "http://idp.example.com/artifact", false, false},
		{"OtherHostAllowed", "http://idp.example.com/artifact", true, true},
		{"AnotherScheme", "ftp://idp.example.com/artifact", true, false},
		{"RelativeLocation", "/artifact", true, false},
		{"HTTPSInUpperCase", "HTTPS://idp.example.com/artifact", false, true},
		{"HTTPSWithoutAHost", "https:///artifact", true, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, transport := artifactSP(t)
			spConfig(sp).AllowInsecureArtifactResolution = tc.haveAllow
			spStore(sp).IDPMetadata.IDPSSODescriptors[0].ArtifactResolutionServices = []saml.IndexedEndpoint{{Binding: saml.SOAPBinding, Location: tc.haveLocation}}

			_, err := resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 0, 1))
			require.Error(t, err)
			assert.Equal(t, tc.expected, len(transport.requests) == 1)
			assert.Equal(t, !tc.expected, errors.Is(err, saml.ErrInsecureEndpoint))
		})
	}
}

func TestSPAcceptsTheConfiguredArtifactSourceID(t *testing.T) {
	sp, transport := artifactSP(t)
	spConfig(sp).IDPArtifactSourceID = &[20]byte{1, 2, 3}

	_, err := resolveArtifact(t, sp, saml.Artifact{SourceID: *spConfig(sp).IDPArtifactSourceID}.String())
	require.ErrorContains(t, privateError(err), "request recorded")

	_, err = resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 0, 1))
	require.ErrorContains(t, privateError(err), "SourceID")
	assert.Len(t, transport.requests, 1)
}

func TestSPResolvesAnArtifactOnce(t *testing.T) {
	t.Run("AfterAFailureWhateverItsIndex", func(t *testing.T) {
		sp, transport := artifactSP(t)

		_, err := resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 0, 1))
		require.ErrorContains(t, privateError(err), "request recorded")

		for _, index := range []uint16{0, 7} {
			_, err = resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, index, 1))
			require.ErrorIs(t, err, saml.ErrReplayed)
		}

		assert.Len(t, transport.requests, 1)

		_, err = resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 0, 2))
		require.ErrorContains(t, privateError(err), "request recorded")
		assert.Len(t, transport.requests, 2)
	})

	t.Run("InTheStoreThatIsSet", func(t *testing.T) {
		sp, _ := artifactSP(t)
		spConfig(sp).MaxIssueDelay, spConfig(sp).MaxClockSkew = 10*time.Minute, time.Minute

		store := newRecordingReplayStore()
		spStore(sp).ReplayStore = store

		_, err := resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 0, 1))
		require.Error(t, err)
		require.Equal(t, 1, store.calls())
		assert.True(t, strings.HasPrefix(store.keys[0], "artifact:"), store.keys[0])
		assert.Equal(t, testNow().Add(12*time.Minute), store.expiries[0])
	})

	t.Run("ForTenMinutesAtLeast", func(t *testing.T) {
		for _, skew := range []time.Duration{0, time.Minute, 4 * time.Minute} {
			sp, _ := artifactSP(t)
			spConfig(sp).MaxClockSkew = skew

			store := newRecordingReplayStore()
			spStore(sp).ReplayStore = store

			_, err := resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 0, 1))
			require.Error(t, err)
			require.Equal(t, 1, store.calls())
			assert.Equal(t, testNow().Add(10*time.Minute), store.expiries[0])
		}
	})

	t.Run("NotWhenTheStoreFails", func(t *testing.T) {
		sp, transport := artifactSP(t)
		store := newRecordingReplayStore()
		store.err = errors.New("the store is down")
		spStore(sp).ReplayStore = store

		_, err := resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 0, 1))
		require.ErrorIs(t, err, saml.ErrServerError)
		require.ErrorIs(t, err, store.err)
		assert.Empty(t, transport.requests)
	})
}

func TestSPArtifactsDoNotFillTheReplayStoreOfAssertions(t *testing.T) {
	sp, transport := artifactSP(t)
	spStore(sp).defaultArtifactReplayStore = unsafe.Pointer(saml.NewMemoryReplayStore(1))
	spStore(sp).defaultReplayStore = unsafe.Pointer(saml.NewMemoryReplayStore(1))

	_, err := resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 0, 1))
	require.ErrorContains(t, privateError(err), "request recorded")

	_, err = resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 0, 2))
	require.ErrorIs(t, err, saml.ErrReplayStoreFull)
	assert.Len(t, transport.requests, 1)

	assert.NoError(t, sp.replayStore(context.Background()).Consume(t.Context(), "assertion:1", testNow().Add(time.Minute)))
}

func TestSPSignsAnArtifactResolve(t *testing.T) {
	testCases := []struct {
		name       string
		haveMethod string
		haveKeyed  bool
		expected   string
	}{
		{"WithoutASignatureMethod", "", true, dsig.RSASHA512SignatureMethod},
		{"WithASignatureMethod", dsig.RSASHA384SignatureMethod, true, dsig.RSASHA384SignatureMethod},
		{"WithoutAKey", "", false, ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, _ := artifactSP(t)
			spConfig(sp).SignatureMethod = tc.haveMethod
			spConfig(sp).SendUnsignedAuthnRequests = false

			if !tc.haveKeyed {
				spConfig(sp).Key = nil
			}

			resolve, err := sp.MakeArtifactResolveRequest(context.Background(), "https://idp.example.com/zero", artifactFor(spStore(sp).IDPMetadata, 0, 1))
			require.NoError(t, err)
			assert.Equal(t, "https://idp.example.com/zero", resolve.Destination)

			if tc.expected == "" {
				assert.Nil(t, resolve.Signature)

				return
			}

			require.NotNil(t, resolve.Signature)
			assert.Equal(t, tc.expected, resolve.Signature.FindElement("./SignedInfo/SignatureMethod").SelectAttrValue("Algorithm", ""))
		})
	}
}

func TestSPWithoutSignatureMethodResolvesAnArtifactEndToEnd(t *testing.T) {
	test, logs := artifactTestIDP(t)
	signed := *cloneSP(&test.SP)
	spConfig(&test.SP).SignatureMethod = ""
	spConfig(&test.SP).SendUnsignedAuthnRequests = true

	metadata := test.SP.Metadata(context.Background())
	require.False(t, *metadata.SPSSODescriptors[0].AuthnRequestsSigned)

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) {
		return metadata, nil
	}}
	artifact, id := issueTestArtifact(t, test, &signed)

	spConfig(&test.SP).HTTPClient = &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		test.IDP.ServeArtifactResolution(w, req)

		return w.Result(), nil
	})}

	assertion, err := resolveArtifact(t, &test.SP, artifact, id)
	require.NoError(t, privateError(err), "%s", logs)
	assert.NotNil(t, assertion.Subject.NameID)
}

func TestSPChecksTheEnvelopeOfAnArtifactResponse(t *testing.T) {
	const header = `<soapenv:Header><x:a xmlns:x="urn:x" %s/></soapenv:Header>`

	testCases := []struct {
		name       string
		haveHeader string
		haveBody   string
		expected   string
	}{
		{name: "AsItIs"},
		{name: "OptionalHeader", haveHeader: ``},
		{name: "HeaderThatNeedntBeUnderstood", haveHeader: `soapenv:mustUnderstand="0"`},
		{name: "HeaderForAnotherActor", haveHeader: `soapenv:mustUnderstand="1" soapenv:actor="urn:other"`},
		{name: "HeaderThatMustBeUnderstood", haveHeader: `soapenv:mustUnderstand="1"`, expected: "must be understood"},
		{name: "HeaderForTheNextActor", haveHeader: `soapenv:mustUnderstand="1" soapenv:actor="` + samlcore.SoapActorNext + `"`, expected: "must be understood"},
		{name: "AnotherElementInTheBody", haveBody: `<x:a xmlns:x="urn:x"/>`, expected: "exactly one child"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := artifactTestIDP(t)
			artifact, id := issueTestArtifact(t, test, &test.SP)
			r, resolveID := artifactResolvePost(t, &test.SP, artifact, nil)
			envelope := serveArtifactResolution(test, r).Body.String()

			if tc.name != "AsItIs" && tc.haveBody == "" {
				envelope = strings.Replace(envelope, "<soapenv:Body>", strings.Replace(header, "%s", tc.haveHeader, 1)+"<soapenv:Body>", 1)
			}

			envelope = strings.Replace(envelope, "</soapenv:Body>", tc.haveBody+"</soapenv:Body>", 1)

			assertion, err := test.SP.ParseXMLArtifactResponse(context.Background(), []byte(envelope), []string{id}, resolveID)
			if tc.expected != "" {
				require.ErrorContains(t, privateError(err), tc.expected)
				assert.Nil(t, assertion)

				return
			}

			require.NoError(t, privateError(err))
		})
	}
}

func artifactSP(t *testing.T) (*Provider, *recordingTransport) {
	t.Helper()

	sp, _ := artifactRequestTo(t, "https://idp.example.com/zero")
	transport := &recordingTransport{}
	spConfig(sp).HTTPClient = &http.Client{Transport: transport}
	spStore(sp).IDPMetadata.IDPSSODescriptors[0].ArtifactResolutionServices = []saml.IndexedEndpoint{
		{Binding: saml.SOAPBinding, Location: "https://idp.example.com/zero", Index: 0},
		{Binding: saml.HTTPPostBinding, Location: "https://idp.example.com/three", Index: 3},
		{Binding: saml.SOAPBinding, Location: "http://idp.example.com/four", Index: 4},
		{Binding: saml.SOAPBinding, Index: 5},
		{Binding: saml.SOAPBinding, Location: "https://idp.example.com/seven", Index: 7},
	}

	return sp, transport
}

func resolveArtifact(t *testing.T, sp *Provider, artifact string, requestIDs ...string) (*saml.Assertion, error) {
	t.Helper()

	r := httptest.NewRequest(http.MethodGet, spConfig(sp).AcsURL.String()+"?"+url.Values{"SAMLart": {artifact}}.Encode(), nil)
	require.NoError(t, r.ParseForm())

	assertion, err := sp.ParseResponse(r, requestIDs)

	return assertion.Assertion(), err
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
