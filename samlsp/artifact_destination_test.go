// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/publicnet"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestArtifactResolutionDoesNotFollowRedirects(t *testing.T) {
	for _, status := range []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var hits atomic.Int32

			internal := httptest.NewTestServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
			internal.Start()

			idp := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, internal.URL, status)
			}))
			idp.Start()

			testCases := []struct {
				name string
				have *http.Client
			}{
				{name: "ClientWithoutACheckRedirect", have: &http.Client{}},
				{name: "CustomClient", have: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}},
			}

			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					test := NewServiceProviderTest(t)
					sp := Provider{Store: &Store{
						IDPMetadata: &saml.EntityDescriptor{},
					}, Config: &Config{
						Clock:       testClock{},
						Key:         test.Key,
						Certificate: test.Certificate,
						MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
						AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
						HTTPClient:  tc.have,
					}}
					require.NoError(t, xml.Unmarshal(test.IDPMetadata, spStore(&sp).IDPMetadata))
					spStore(&sp).IDPMetadata.IDPSSODescriptors[0].ArtifactResolutionServices = []saml.IndexedEndpoint{{Binding: saml.SOAPBinding, Location: idp.URL}}

					req, err := http.NewRequest(http.MethodPost, spConfig(&sp).AcsURL.String(), strings.NewReader(url.Values{"SAMLart": {artifactFor(spStore(&sp).IDPMetadata, 0, 1)}}.Encode()))
					require.NoError(t, err)
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					require.NoError(t, req.ParseForm())

					_, err = sp.ParseResponse(req, nil)
					require.NotNil(t, err)
					assert.Equal(t, int32(0), hits.Load())
					assert.ErrorContains(t, privateError(err), "HTTP status")
				})
			}
		})
	}

	t.Run("TheClientOfTheCallerIsNotChanged", func(t *testing.T) {
		client := &http.Client{}
		test := NewServiceProviderTest(t)
		sp := Provider{Store: &Store{
			IDPMetadata: &saml.EntityDescriptor{},
		}, Config: &Config{
			Clock:       testClock{},
			Key:         test.Key,
			Certificate: test.Certificate,
			MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
			AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
			HTTPClient:  client,
		}}
		require.NoError(t, xml.Unmarshal(test.IDPMetadata, spStore(&sp).IDPMetadata))
		_, _ = sp.handleArtifactRequest(context.Background(), artifactFor(spStore(&sp).IDPMetadata, 0, 1), nil)

		assert.Nil(t, client.CheckRedirect)
		assert.Nil(t, http.DefaultClient.CheckRedirect)
	})
}

func TestArtifactResolutionLimitsResponseSize(t *testing.T) {
	previous := samlcore.MaxSOAPResponseSize
	samlcore.MaxSOAPResponseSize = 1024

	t.Cleanup(func() { samlcore.MaxSOAPResponseSize = previous })

	testCases := []struct {
		name     string
		have     int
		expected bool
	}{
		{"AtTheLimit", 1024, false},
		{"OverTheLimit", 1025, true},
		{"FarOverTheLimit", 1 << 20, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(bytes.Repeat([]byte(" "), tc.have))
			}))
			idp.Start()

			sp, req := artifactRequestTo(t, idp.URL)
			_, err := sp.ParseResponse(req, nil)
			require.NotNil(t, err)

			reason := privateError(err)
			if tc.expected {
				assert.ErrorContains(t, reason, "larger than 1024 bytes")
			} else {
				assert.False(t, strings.Contains(reason.Error(), "larger than"), reason.Error())
			}
		})
	}
}

func TestArtifactResolutionTimeout(t *testing.T) {
	previous := defaultSOAPTimeout
	defaultSOAPTimeout = 50 * time.Millisecond

	t.Cleanup(func() { defaultSOAPTimeout = previous })

	release := make(chan struct{})
	idp := httptest.NewTestServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	idp.Start()
	t.Cleanup(func() { close(release) })

	t.Run("TheDefaultClientHasOne", func(t *testing.T) {
		public := publicnet.Transport
		publicnet.Transport = func() http.RoundTripper { return http.DefaultTransport }

		t.Cleanup(func() { publicnet.Transport = public })

		sp, req := artifactRequestTo(t, idp.URL)
		spConfig(sp).HTTPClient = nil
		start := time.Now()
		_, err := sp.ParseResponse(req, nil)
		require.NotNil(t, err)
		assert.ErrorContains(t, privateError(err), "cannot resolve artifact")
		assert.True(t, time.Since(start) < 5*time.Second)
	})

	t.Run("TheClientOfTheCallerDecides", func(t *testing.T) {
		sp, req := artifactRequestTo(t, idp.URL)

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := sp.ParseResponse(req.WithContext(ctx), nil)
		require.NotNil(t, err)
		assert.True(t, time.Since(start) >= 400*time.Millisecond, "took %s", time.Since(start))
	})
}

func TestArtifactResolutionDefaultClientOnlyConnectsToPublicAddresses(t *testing.T) {
	var hits atomic.Int32

	idp := httptest.NewTestServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	idp.Start()

	sp, req := artifactRequestTo(t, idp.URL)
	spConfig(sp).HTTPClient = nil

	_, err := sp.ParseResponse(req, nil)
	require.ErrorIs(t, privateError(err), publicnet.ErrNotPublic)
	assert.Zero(t, hits.Load())
}

func TestSPRefusesAResolvedResponseForAnotherDestination(t *testing.T) {
	const location = "https://idp.example.com/artifact"

	testCases := []struct {
		name     string
		have     func(response *etree.Element)
		signed   bool
		expected bool
	}{
		{name: "AcsURL", have: func(*etree.Element) {}, expected: true},
		{name: "AcsURLSigned", have: func(*etree.Element) {}, signed: true, expected: true},
		{name: "Missing", have: func(response *etree.Element) { response.RemoveAttr("Destination") }, expected: true},
		{name: "MissingSigned", have: func(response *etree.Element) { response.RemoveAttr("Destination") }, signed: true},
		{name: "ResolutionEndpoint", have: func(response *etree.Element) { response.CreateAttr("Destination", location) }},
		{name: "ResolutionEndpointSigned", have: func(response *etree.Element) { response.CreateAttr("Destination", location) }, signed: true},
		{name: "Another", have: func(response *etree.Element) { response.CreateAttr("Destination", "https://other.example.com/acs") }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)

			response := test.unsignedResponse(t, loginRequestID, test.sign(t, test.assertion(t, "id-assertion", loginRequestID)))
			tc.have(response)

			if tc.signed {
				response = test.sign(t, response)
			}

			spStore(test.sp).IDPMetadata.IDPSSODescriptors[0].ArtifactResolutionServices = []saml.IndexedEndpoint{{Binding: saml.SOAPBinding, Location: location}}
			spConfig(test.sp).HTTPClient = &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				resolve := etree.NewDocument()
				if _, err := resolve.ReadFrom(r.Body); err != nil {
					return nil, err
				}

				message := test.artifactResponse(t, response)
				message.CreateAttr("InResponseTo", resolve.FindElement("//ArtifactResolve").SelectAttrValue("ID", ""))

				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(soapEnvelopeOf(t, message)))}, nil
			})}

			assertion, err := resolveArtifact(t, test.sp, artifactFor(spStore(test.sp).IDPMetadata, 0, 1), loginRequestID)
			if tc.expected {
				require.NoError(t, privateError(err))
				assert.NotNil(t, assertion)

				return
			}

			require.ErrorIs(t, err, saml.ErrDestinationMismatch)
			assert.Nil(t, assertion)
		})
	}
}

type recordingTransport struct {
	requests []*http.Request
	bodies   []string
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}

	r.requests, r.bodies = append(r.requests, req), append(r.bodies, string(body))

	return nil, errors.New("request recorded")
}

func artifactFor(metadata *saml.EntityDescriptor, index uint16, handle byte) string {
	return saml.Artifact{EndpointIndex: index, SourceID: saml.ArtifactSourceID(metadata.EntityID), MessageHandle: [20]byte{handle}}.String()
}

func artifactRequestTo(t *testing.T, location string) (*Provider, *http.Request) {
	t.Helper()
	test := NewServiceProviderTest(t)
	sp := &Provider{Store: &Store{
		IDPMetadata: &saml.EntityDescriptor{},
	}, Config: &Config{
		Clock:       testClock{},
		Key:         test.Key,
		Certificate: test.Certificate,
		MetadataURL: mustParseURL("https://sp.example.com/saml2/metadata"),
		AcsURL:      mustParseURL("https://sp.example.com/saml2/acs"),
		HTTPClient:  &http.Client{},
	}}
	require.NoError(t, xml.Unmarshal(test.IDPMetadata, spStore(sp).IDPMetadata))
	spStore(sp).IDPMetadata.IDPSSODescriptors[0].ArtifactResolutionServices = []saml.IndexedEndpoint{{Binding: saml.SOAPBinding, Location: location}}

	req, err := http.NewRequest(http.MethodPost, spConfig(sp).AcsURL.String(), strings.NewReader(url.Values{"SAMLart": {artifactFor(spStore(sp).IDPMetadata, 0, 1)}}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, req.ParseForm())

	return sp, req
}
