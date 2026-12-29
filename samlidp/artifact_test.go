// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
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
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/xmlenc"
)

func TestMemoryArtifactStore(t *testing.T) {
	advance := replayTestClock(t)
	ctx := context.Background()
	store := newTestArtifactStore(2)
	store.AnonymousLimit = -1

	entry, err := store.GetArtifact(ctx, "a")
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Nil(t, entry)

	message := []byte("<message/>")
	require.NoError(t, store.SaveArtifact(ctx, "a", ArtifactEntry{ServiceProviderEntityID: "sp", Message: message, Expires: testNow().Add(time.Minute)}))

	message[0] = '!'

	entry, err = store.GetArtifact(ctx, "a")
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.Equal(t, entry.ServiceProviderEntityID, "sp")
	assert.Equal(t, string(entry.Message), "<message/>")
	assert.True(t, entry.Expires.Equal(testNow().Add(time.Minute)))

	entry.Message[0] = '!'

	entry, err = store.GetArtifact(ctx, "a")
	require.NoError(t, err)
	assert.Equal(t, string(entry.Message), "<message/>")

	require.NoError(t, store.SaveArtifact(ctx, "b", ArtifactEntry{Expires: testNow().Add(2 * time.Minute)}))
	assert.True(t, errors.Is(store.SaveArtifact(ctx, "c", ArtifactEntry{Expires: testNow().Add(time.Minute)}), saml.ErrArtifactStoreFull))
	assert.Equal(t, store.Len(), 2)

	require.NoError(t, store.DeleteArtifact(ctx, "b"))
	require.NoError(t, store.DeleteArtifact(ctx, "b"))
	require.NoError(t, store.SaveArtifact(ctx, "b", ArtifactEntry{Expires: testNow().Add(2 * time.Minute)}))

	advance(time.Minute)

	entry, err = store.GetArtifact(ctx, "a")
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Nil(t, entry)

	advance(time.Minute)
	require.NoError(t, store.SaveArtifact(ctx, "c", ArtifactEntry{Expires: testNow().Add(time.Minute)}))
	assert.Equal(t, store.Len(), 1)

	assert.Equal(t, newTestArtifactStore(0).capacity, saml.DefaultMemoryArtifactStoreCapacity)
}

func TestMemoryArtifactStoreLimits(t *testing.T) {
	advance := replayTestClock(t)
	ctx := context.Background()

	store := newTestArtifactStore(12)
	store.PrincipalLimit = 2

	save := func(principal, key string, lifetime time.Duration) error {
		return store.SaveArtifact(ctx, key, ArtifactEntry{Principal: principal, Expires: testNow().Add(lifetime)})
	}

	require.NoError(t, save("a", "a1", time.Minute))
	require.NoError(t, save("a", "a2", time.Hour))
	require.ErrorIs(t, save("a", "a3", time.Hour), saml.ErrArtifactPrincipalLimit)
	require.NoError(t, save("a", "a2", time.Hour), "an entry that is replaced doesn't count twice")
	require.NoError(t, save("b", "b1", time.Hour))

	for i := range 3 {
		require.NoError(t, save("", fmt.Sprintf("anonymous%d", i), time.Hour))
	}

	require.ErrorIs(t, save("", "anonymous3", time.Hour), saml.ErrArtifactPrincipalLimit)
	require.NoError(t, save("c", "c1", time.Hour))

	require.NoError(t, store.DeleteArtifact(ctx, "a2"))
	require.NoError(t, save("a", "a3", time.Hour))
	require.ErrorIs(t, save("a", "a4", time.Hour), saml.ErrArtifactPrincipalLimit)

	advance(time.Minute)
	require.NoError(t, save("a", "a4", time.Hour))
}

func TestMemoryArtifactStoreLimitDefaultsAndOff(t *testing.T) {
	replayTestClock(t)

	testCases := []struct {
		name                              string
		havePrincipal                     string
		havePrincipalLimit, haveAnonymous int
		expected                          int
	}{
		{"PrincipalDefault", "a", 0, -1, saml.DefaultMemoryArtifactStorePrincipalLimit},
		{"PrincipalOff", "a", -1, 1, 400},
		{"AnonymousDefault", "", -1, 0, 100},
		{"AnonymousSet", "", 1, 7, 7},
		{"AnonymousOff", "", 1, -1, 400},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestArtifactStore(400)
			store.PrincipalLimit, store.AnonymousLimit = tc.havePrincipalLimit, tc.haveAnonymous

			for i := range 450 {
				_ = store.SaveArtifact(context.Background(), fmt.Sprintf("key%d", i), ArtifactEntry{Principal: tc.havePrincipal, Expires: testNow().Add(time.Minute)})
			}

			assert.Equal(t, store.Len(), tc.expected)
		})
	}
}

func TestArtifactStoreCannotBeFilledByOneUserOrAnonymously(t *testing.T) {
	session := func(user string) *mockSessionProvider {
		return &mockSessionProvider{GetSessionFunc: func(http.ResponseWriter, *http.Request, *AuthnRequest) *saml.Session {
			if user == "" {
				return nil
			}

			return &saml.Session{ID: fmt.Sprintf("session-%x", samlcore.RandomBytes(8)), NameID: user, UserName: user}
		}}
	}

	testCases := []struct {
		name string
		have func(t *testing.T, test *IdentityProviderTest) int
	}{
		{name: "OneUser", have: func(_ *testing.T, test *IdentityProviderTest) int {
			useSessionProvider(&test.IDP, session("mallory"))

			w := httptest.NewRecorder()
			test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/launch", nil), IDPInitiatedRequest{
				ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), ProtocolBinding: saml.HTTPArtifactBinding,
			})

			return w.Code
		}},
		{name: "NobodyLoggedIn", have: func(t *testing.T, test *IdentityProviderTest) int {
			useSessionProvider(&test.IDP, session(""))

			spConfig(&test.SP).SignatureMethod = ""
			spConfig(&test.SP).SendUnsignedAuthnRequests = true

			w, _ := serveSSOModified(t, test, func(request *saml.AuthnRequest) {
				request.ProtocolBinding = saml.HTTPArtifactBinding
				request.IsPassive = new(true)
			})

			return w.Code
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := artifactTestIDP(t)
			signatureMethod := spConfig(&test.SP).SignatureMethod

			store := newTestArtifactStore(8)
			store.PrincipalLimit = 2
			test.Store().ArtifactStore = store

			codes := map[int]int{}
			for range 20 {
				codes[tc.have(t, test)]++
			}

			assert.Equal(t, codes, map[int]int{http.StatusOK: 2, http.StatusInternalServerError: 18})
			assert.Equal(t, store.Len(), 2)

			spConfig(&test.SP).SignatureMethod = signatureMethod
			spConfig(&test.SP).SendUnsignedAuthnRequests = false

			useSessionProvider(&test.IDP, session("alice"))

			w, _ := artifactSSO(t, test, &test.SP, nil)
			postedArtifact(t, w)
		})
	}
}

func TestMemoryArtifactStoreConcurrentUse(t *testing.T) {
	store := newTestArtifactStore(0)
	ctx := context.Background()
	expires := time.Now().Add(time.Hour)

	var wg sync.WaitGroup

	for i := range 16 {
		wg.Go(func() {
			key := strconv.Itoa(i)

			for range 100 {
				assert.NoError(t, store.SaveArtifact(ctx, key, ArtifactEntry{Message: []byte(key), Expires: expires}))

				entry, err := store.GetArtifact(ctx, key)
				assert.NoError(t, err)
				assert.True(t, entry != nil && string(entry.Message) == key)
				assert.NoError(t, store.DeleteArtifact(ctx, key))

				store.Len()
			}
		})
	}

	wg.Wait()
	assert.Equal(t, store.Len(), 0)
}

func TestIdentityProviderDefaultArtifactStore(t *testing.T) {
	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}

	store := idp.artifactStore(context.Background())
	require.NotNil(t, store)
	assert.True(t, store == idp.artifactStore(context.Background()))

	clone := *cloneIDP(idp)
	assert.True(t, clone.artifactStore(context.Background()) == store)

	custom := newTestArtifactStore(1)
	idpStore(idp).ArtifactStore = custom
	assert.True(t, idp.artifactStore(context.Background()) == ArtifactStore(custom))

	assert.Equal(t, idp.artifactLifetime(context.Background()), saml.DefaultArtifactLifetime)

	idpConfig(idp).ArtifactLifetime = 5 * time.Second
	assert.Equal(t, idp.artifactLifetime(context.Background()), 5*time.Second)
}

func TestMetadataArtifactResolutionService(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	assert.Len(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].ArtifactResolutionServices, 0)

	test.Config().ArtifactResolutionURL = mustParseURL(artifactTestURL)

	buf, err := xml.Marshal(test.IDP.Metadata(context.Background()))
	require.NoError(t, err)

	assert.Contains(t, string(buf), `<ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp.example.com/saml/artifact" index="0"></ArtifactResolutionService>`)

	var parsed saml.EntityDescriptor

	require.NoError(t, xml.Unmarshal(buf, &parsed))
	assert.Equal(t, parsed.IDPSSODescriptors[0].ArtifactResolutionServices, []saml.IndexedEndpoint{
		{Binding: saml.SOAPBinding, Location: artifactTestURL, Index: 0},
	})

	for _, endpoint := range parsed.IDPSSODescriptors[0].SingleSignOnServices {
		assert.True(t, endpoint.Binding != saml.HTTPArtifactBinding)
	}

	spStore(&test.SP).IDPMetadata = &parsed
	assert.Equal(t, test.SP.GetArtifactBindingLocation(context.Background(), saml.SOAPBinding), artifactTestURL)
}

func TestHandlerServesArtifactResolution(t *testing.T) {
	test, _ := artifactTestIDP(t)

	w := httptest.NewRecorder()
	test.IDP.Handler(context.Background()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, artifactTestURL, nil))
	assert.Equal(t, w.Code, http.StatusMethodNotAllowed)

	test.Config().ArtifactResolutionURL = url.URL{}

	w = httptest.NewRecorder()
	test.IDP.Handler(context.Background()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, artifactTestURL, nil))
	assert.Equal(t, w.Code, http.StatusNotFound)

	r, _ := artifactResolvePost(t, &test.SP, saml.Artifact{}.String(), nil)
	assert.Equal(t, serveArtifactResolution(test, r).Code, http.StatusNotFound)
}

func TestArtifactBindingIsNotOfferedWithoutArtifactStore(t *testing.T) {
	test, _ := artifactTestIDP(t)

	endpoints := []saml.IndexedEndpoint{
		{Binding: saml.HTTPArtifactBinding, Location: "https://sp.example.com/saml2/artifact", Index: 1},
		{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml2/acs", Index: 2},
	}

	issuanceMetadata(test, func(descriptor *saml.SPSSODescriptor) { descriptor.AssertionConsumerServices = endpoints })

	body := signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) {
		request.ProtocolBinding, request.AssertionConsumerServiceURL = "", ""
	})
	resolve, _ := artifactResolvePost(t, &test.SP, saml.Artifact{}.String(), nil)

	test.IDP.Store = storageWithoutArtifacts{test.Store()}

	assert.Len(t, test.IDP.Metadata(context.Background()).IDPSSODescriptors[0].ArtifactResolutionServices, 0)

	w := httptest.NewRecorder()
	test.IDP.Handler(context.Background()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, artifactTestURL, nil))
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, http.StatusNotFound, serveArtifactResolution(test, resolve).Code)

	w = serveSSO(test, replayPostRequest(body, nil))
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())

	doc, _ := postedResponse(t, w.Body.String())
	assert.Equal(t, "https://sp.example.com/saml2/acs", doc.Root().SelectAttrValue("Destination", ""))
}

func TestArtifactACSSelection(t *testing.T) {
	isDefault, notDefault := true, false

	const (
		post         = "https://sp.example.com/saml2/acs"
		artifact     = "https://sp.example.com/saml2/artifact"
		shared       = "https://sp.example.com/saml2/shared"
		insecure     = "http://sp.example.com/saml2/artifact"
		unregistered = "https://evil.example.com/saml2/acs"
	)

	both := []saml.IndexedEndpoint{
		{Binding: saml.HTTPPostBinding, Location: post, Index: 1},
		{Binding: saml.HTTPArtifactBinding, Location: artifact, Index: 2},
		{Binding: saml.HTTPArtifactBinding, Location: shared, Index: 3},
		{Binding: saml.HTTPPostBinding, Location: shared, Index: 4},
	}

	type want struct {
		binding, location    string
		refused, unsupported bool
	}

	testCases := []struct {
		name             string
		haveEndpoints    []saml.IndexedEndpoint
		haveMutate       func(*saml.AuthnRequest)
		expectedEnabled  want
		expectedDisabled want
	}{
		{
			name:          "ProtocolBindingAndURL",
			haveEndpoints: both,
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = saml.HTTPArtifactBinding, artifact
			},
			expectedEnabled:  want{binding: saml.HTTPArtifactBinding, location: artifact},
			expectedDisabled: want{binding: saml.HTTPPostBinding, location: post, unsupported: true},
		},
		{
			name:          "ProtocolBindingAndAURLWithBothBindings",
			haveEndpoints: both,
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = saml.HTTPArtifactBinding, shared
			},
			expectedEnabled:  want{binding: saml.HTTPArtifactBinding, location: shared},
			expectedDisabled: want{binding: saml.HTTPPostBinding, location: post, unsupported: true},
		},
		{
			name:          "ProtocolBindingHTTPPOSTAndAURLWithBothBindings",
			haveEndpoints: both,
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = saml.HTTPPostBinding, shared
			},
			expectedEnabled:  want{binding: saml.HTTPPostBinding, location: shared},
			expectedDisabled: want{binding: saml.HTTPPostBinding, location: shared},
		},
		{
			name:          "ProtocolBindingHTTPPOSTAndTheURLOfAnArtifactEndpoint",
			haveEndpoints: both,
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = saml.HTTPPostBinding, artifact
			},
			expectedEnabled:  want{refused: true},
			expectedDisabled: want{refused: true},
		},
		{
			name:          "ProtocolBindingAlone",
			haveEndpoints: both,
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = saml.HTTPArtifactBinding, ""
			},
			expectedEnabled:  want{binding: saml.HTTPArtifactBinding, location: artifact},
			expectedDisabled: want{binding: saml.HTTPPostBinding, location: post, unsupported: true},
		},
		{
			name:          "ProtocolBindingAndAURLThatIsNotInTheMetadata",
			haveEndpoints: both,
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = saml.HTTPArtifactBinding, unregistered
			},
			expectedEnabled:  want{refused: true},
			expectedDisabled: want{refused: true},
		},
		{
			name:          "IndexOfAnArtifactEndpoint",
			haveEndpoints: both,
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL, r.AssertionConsumerServiceIndex = "", "", "2"
			},
			expectedEnabled:  want{binding: saml.HTTPArtifactBinding, location: artifact},
			expectedDisabled: want{refused: true},
		},
		{
			name:          "URLOfAnArtifactEndpoint",
			haveEndpoints: both,
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = "", artifact
			},
			expectedEnabled:  want{binding: saml.HTTPArtifactBinding, location: artifact},
			expectedDisabled: want{refused: true},
		},
		{
			name:          "URLWithBothBindingsUsesTheFirstInTheMetadata",
			haveEndpoints: both,
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = "", shared
			},
			expectedEnabled:  want{binding: saml.HTTPArtifactBinding, location: shared},
			expectedDisabled: want{binding: saml.HTTPPostBinding, location: shared},
		},
		{
			name:          "NoEndpointNamedAndHTTPPOSTFirst",
			haveEndpoints: both,
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = "", ""
			},
			expectedEnabled:  want{binding: saml.HTTPPostBinding, location: post},
			expectedDisabled: want{binding: saml.HTTPPostBinding, location: post},
		},
		{
			name: "NoEndpointNamedAndAnArtifactEndpointIsTheDefault",
			haveEndpoints: []saml.IndexedEndpoint{
				{Binding: saml.HTTPPostBinding, Location: post, Index: 1, IsDefault: &notDefault},
				{Binding: saml.HTTPArtifactBinding, Location: artifact, Index: 2, IsDefault: &isDefault},
			},
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = "", ""
			},
			expectedEnabled:  want{binding: saml.HTTPArtifactBinding, location: artifact},
			expectedDisabled: want{binding: saml.HTTPPostBinding, location: post},
		},
		{
			name:          "OnlyAnArtifactEndpoint",
			haveEndpoints: []saml.IndexedEndpoint{{Binding: saml.HTTPArtifactBinding, Location: artifact, Index: 1}},
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = "", ""
			},
			expectedEnabled:  want{binding: saml.HTTPArtifactBinding, location: artifact},
			expectedDisabled: want{refused: true},
		},
		{
			name: "AnInsecureArtifactEndpointThatIsNamed",
			haveEndpoints: []saml.IndexedEndpoint{
				{Binding: saml.HTTPPostBinding, Location: post, Index: 1},
				{Binding: saml.HTTPArtifactBinding, Location: insecure, Index: 2},
			},
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = saml.HTTPArtifactBinding, insecure
			},
			expectedEnabled:  want{refused: true},
			expectedDisabled: want{binding: saml.HTTPPostBinding, location: post, unsupported: true},
		},
		{
			name: "AnInsecureArtifactEndpointThatIsTheDefault",
			haveEndpoints: []saml.IndexedEndpoint{
				{Binding: saml.HTTPArtifactBinding, Location: insecure, Index: 1, IsDefault: &isDefault},
				{Binding: saml.HTTPArtifactBinding, Location: artifact, Index: 2},
			},
			haveMutate: func(r *saml.AuthnRequest) {
				r.ProtocolBinding, r.AssertionConsumerServiceURL = saml.HTTPArtifactBinding, ""
			},
			expectedEnabled:  want{binding: saml.HTTPArtifactBinding, location: artifact},
			expectedDisabled: want{refused: true},
		},
	}

	for _, tc := range testCases {
		for _, enabled := range []bool{true, false} {
			name, expected := tc.name+"/Enabled", tc.expectedEnabled
			if !enabled {
				name, expected = tc.name+"/Disabled", tc.expectedDisabled
			}

			t.Run(name, func(t *testing.T) {
				test, _ := artifactTestIDP(t)
				artifactACSMetadata(test, tc.haveEndpoints...)

				if !enabled {
					test.Config().ArtifactResolutionURL = url.URL{}
				}

				body := signedPostBody(t, &test.SP, tc.haveMutate)

				req, err := NewAuthnRequest(&test.IDP, replayPostRequest(body, nil))
				require.NoError(t, err)

				err = req.Validate()

				switch {
				case expected.refused:
					require.NotNil(t, err)
					assert.Nil(t, req.acsEndpoint)

					assert.False(t, req.Respondable(), "a request with no endpoint can't be answered with a status")
					assert.True(t, errors.Is(err, saml.ErrNoResponseEndpoint), "error: %v", err)

					return
				case expected.unsupported:
					require.True(t, req.Respondable(), "error: %v", err)
					require.True(t, errors.Is(err, saml.ErrUnsupportedBinding), "error: %v", err)

					status := test.IDP.ErrorStatus(nil, err)
					assert.Equal(t, status.StatusCode.Value, saml.StatusResponder)
					assert.Equal(t, status.StatusCode.StatusCode.Value, saml.StatusUnsupportedBinding)
				default:
					require.NoError(t, err)
				}

				require.NotNil(t, req.acsEndpoint)
				assert.Equal(t, req.acsEndpoint.Binding, expected.binding)
				assert.Equal(t, req.acsEndpoint.Location, expected.location)
			})
		}
	}
}

func TestServeSSODeliversResponseByArtifactRedirect(t *testing.T) {
	test, _ := artifactTestIDP(t)
	test.Config().ArtifactRedirectEncoding = true
	artifactACSMetadata(test,
		saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml2/acs", Index: 1},
		saml.IndexedEndpoint{Binding: saml.HTTPArtifactBinding, Location: "https://sp.example.com/saml2/acs?via=artifact", Index: 2},
	)

	store := newTestArtifactStore(0)
	test.Store().ArtifactStore = store

	w, id := artifactSSO(t, test, &test.SP, func(request *saml.AuthnRequest) {
		request.AssertionConsumerServiceURL = "https://sp.example.com/saml2/acs?via=artifact"
	})

	location, value := redirectedArtifact(t, w)

	assert.Equal(t, location.Scheme+"://"+location.Host+location.Path, "https://sp.example.com/saml2/acs")
	assert.Equal(t, location.Query(), url.Values{
		"via":        {"artifact"},
		"SAMLart":    {value},
		"RelayState": {"relay state&"},
	})
	assert.False(t, strings.Contains(w.Body.String(), "SAMLResponse"))

	artifact, err := saml.ParseArtifact(value)
	require.NoError(t, err)
	assert.Equal(t, artifact.EndpointIndex, uint16(0))
	assert.Equal(t, artifact.SourceID, saml.ArtifactSourceID("https://idp.example.com/saml/metadata"))

	assert.Equal(t, store.Len(), 1)

	key := test.IDP.artifactKey(context.Background(), artifact)
	assert.True(t, strings.HasPrefix(key, "artifact:"))
	assert.Len(t, key, len("artifact:")+64)

	entry, err := store.GetArtifact(context.Background(), key)
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.Equal(t, entry.ServiceProviderEntityID, "https://sp.example.com/saml2/metadata")
	assert.True(t, entry.Expires.Equal(testNow().Add(saml.DefaultArtifactLifetime)))

	var response saml.Response

	require.NoError(t, xml.Unmarshal(entry.Message, &response))
	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Equal(t, response.Destination, "https://sp.example.com/saml2/acs?via=artifact")
	assert.NotNil(t, response.Signature)
	assert.True(t, response.Assertion != nil || response.EncryptedAssertion != nil)

	for name, values := range store.entries {
		assert.False(t, strings.Contains(name, value))
		assert.False(t, bytes.Contains(values.Message, []byte(value)))
	}
}

func TestServeSSOArtifactsAreUnique(t *testing.T) {
	test, _ := artifactTestIDP(t)

	seen := map[string]bool{}

	for range 8 {
		artifact, _ := issueTestArtifact(t, test, &test.SP)
		assert.False(t, seen[artifact])

		seen[artifact] = true
	}
}

func TestServeSSODeliversResponseByArtifactForm(t *testing.T) {
	test, _ := artifactTestIDP(t)
	test.Config().ArtifactLifetime = 10 * time.Second

	store := newTestArtifactStore(0)
	test.Store().ArtifactStore = store

	w, _ := artifactSSO(t, test, &test.SP, nil)

	require.Equal(t, w.Code, http.StatusOK)
	assert.Equal(t, w.Header().Get("Cache-Control"), "no-cache, no-store")
	assert.Equal(t, w.Header().Get("Pragma"), "no-cache")

	assert.Equal(t, w.Header().Get("Location"), "")

	body := w.Body.String()
	assert.Contains(t, body, `<form method="post" action="https://sp.example.com/saml2/acs"`)
	assert.Contains(t, body, `<input type="hidden" name="RelayState" value="relay state&amp;" />`)
	assert.False(t, strings.Contains(body, "SAMLResponse"))

	const marker = `<input type="hidden" name="SAMLart" value="`

	_, after, ok := strings.Cut(body, marker)
	require.True(t, ok)

	value, _, _ := strings.Cut(after, `"`)

	artifact, err := saml.ParseArtifact(html.UnescapeString(value))
	require.NoError(t, err)

	entry, err := store.GetArtifact(context.Background(), test.IDP.artifactKey(context.Background(), artifact))
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.True(t, entry.Expires.Equal(testNow().Add(10*time.Second)))
}

func TestServeSSODeliversErrorResponseByArtifact(t *testing.T) {
	test, _ := artifactTestIDP(t)
	test.Config().AssertionMaker = assertionMakerFunc(func(*AuthnRequest, *saml.Session) error { return errors.New("boom") })

	artifact, id := issueTestArtifact(t, test, &test.SP)

	r, resolveID := artifactResolvePost(t, &test.SP, artifact, nil)

	response, message := artifactResponse(t, serveArtifactResolution(test, r))
	assert.Equal(t, response.InResponseTo, resolveID)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	require.NotNil(t, message)
	require.NotNil(t, response.Response)
	assert.Equal(t, response.Response.InResponseTo, id)
	assert.Equal(t, response.Response.Status.StatusCode.Value, saml.StatusResponder)
	assert.True(t, response.Response.Assertion == nil && response.Response.EncryptedAssertion == nil)
}

func TestServeSSOArtifactStoreFailure(t *testing.T) {
	test, logs := artifactTestIDP(t)
	test.Store().ArtifactStore = &failingArtifactStore{MemoryArtifactStore: newTestArtifactStore(0), saveErr: errors.New("store down")}

	w, _ := artifactSSO(t, test, &test.SP, nil)
	assert.Equal(t, w.Code, http.StatusInternalServerError)
	assert.Equal(t, w.Header().Get("Location"), "")
	assert.False(t, strings.Contains(w.Body.String(), "store down"))
	assert.Contains(t, logs.String(), "store down")
}

func TestWriteResponseDeletesArtifactThatIsNotSent(t *testing.T) {
	f := newPropagationFixture(t)
	f.test.Config().ArtifactResolutionURL = mustParseURL(artifactTestURL)
	f.test.Config().Observer = logObserver(io.Discard)

	store := &failingArtifactStore{MemoryArtifactStore: newTestArtifactStore(0)}
	f.test.Store().ArtifactStore = store
	f.provider.closed = map[string]bool{f.session.ID: true}

	body := signedPostBody(t, f.a, func(request *saml.AuthnRequest) { request.ProtocolBinding = saml.HTTPArtifactBinding })

	req, err := NewAuthnRequest(&f.test.IDP, replayPostRequest(body, nil))
	require.NoError(t, err)
	require.NoError(t, req.Validate())

	req.Session = f.session
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, f.session))

	w := httptest.NewRecorder()

	err = req.WriteResponse(w)
	assert.True(t, errors.Is(err, saml.ErrResponseNotBuilt))
	assert.True(t, errors.Is(err, saml.ErrSessionParticipantsClosed))
	assert.Equal(t, w.Header().Get("Location"), "")
	assert.False(t, strings.Contains(w.Body.String(), "SAMLart"))
	assert.Len(t, store.deleted, 1)
	assert.Equal(t, store.Len(), 0)
}

func TestPostBindingRefusesArtifactEndpoint(t *testing.T) {
	test, _ := artifactTestIDP(t)

	body := signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) { request.ProtocolBinding = saml.HTTPArtifactBinding })

	req, err := NewAuthnRequest(&test.IDP, replayPostRequest(body, nil))
	require.NoError(t, err)
	require.NoError(t, req.Validate())
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, &saml.Session{ID: "f00f00", UserName: "alice", NameID: "alice"}))

	_, err = req.PostBinding()
	assert.ErrorContains(t, err, "unsupported binding")

	delivery, err := req.ArtifactBinding()
	require.NoError(t, err)
	assert.Equal(t, delivery.URL, "https://sp.example.com/saml2/acs")

	test.Config().ArtifactResolutionURL = url.URL{}
	_, err = req.ArtifactBinding()
	assert.NotNil(t, err)

	test.Config().ArtifactResolutionURL = mustParseURL(artifactTestURL)
	req.acsEndpoint = &saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: "https://sp.example.com/saml2/acs"}
	_, err = req.ArtifactBinding()
	assert.NotNil(t, err)

	req.acsEndpoint = &saml.IndexedEndpoint{Binding: saml.HTTPArtifactBinding, Location: "http://sp.example.com/saml2/acs"}
	_, err = req.ArtifactBinding()
	assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint))
}

func TestServeIDPInitiatedDeliversResponseByArtifact(t *testing.T) {
	test, _ := artifactTestIDP(t)
	artifactACSMetadata(test, saml.IndexedEndpoint{Binding: saml.HTTPArtifactBinding, Location: "https://sp.example.com/saml2/acs", Index: 1})

	w := httptest.NewRecorder()
	test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp", nil), IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String(), RelayState: "ThisIsTheRelayState"})

	form := postedArtifact(t, w)
	assert.Equal(t, form.Get("RelayState"), "ThisIsTheRelayState")

	r, id := artifactResolvePost(t, &test.SP, form.Get("SAMLart"), nil)
	assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, "")
}

func TestServeArtifactResolution(t *testing.T) {
	test, logs := artifactTestIDP(t)

	artifact, authnRequestID := issueTestArtifact(t, test, &test.SP)

	r, id := artifactResolvePost(t, &test.SP, artifact, nil)
	message := assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)

	_, err := sigverify.VerifyEnveloped(message, sigverify.CertificateKeys([]*x509.Certificate{mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))}), anySignaturePolicy)
	require.NoError(t, err)
	assert.Equal(t, message.SelectAttrValue("Destination", ""), "https://sp.example.com/saml2/acs")

	assert.Equal(t, test.Store().loadDefaultArtifactStore().Len(), 0)
	assert.Equal(t, logs.String(), "")
}

func TestServeArtifactResolutionAcceptsDestination(t *testing.T) {
	test, _ := artifactTestIDP(t)

	artifact, authnRequestID := issueTestArtifact(t, test, &test.SP)

	r, id := artifactResolvePost(t, &test.SP, artifact, func(request *saml.ArtifactResolve) { request.Destination = artifactTestURL })
	assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)
}

func TestServeArtifactResolutionResolvesOnce(t *testing.T) {
	test, logs := artifactTestIDP(t)

	artifact, authnRequestID := issueTestArtifact(t, test, &test.SP)

	r, id := artifactResolvePost(t, &test.SP, artifact, nil)
	assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)

	b := soapLogoutServiceProviderB(t, test)

	for _, sp := range []*samlsp.Provider{&test.SP, b, &test.SP} {
		r, id = artifactResolvePost(t, sp, artifact, nil)
		assertEmptyArtifactResponse(t, serveArtifactResolution(test, r), id)
	}

	assert.Contains(t, logs.String(), "artifact not resolved: https://sp.example.com/saml2/metadata sent an artifact that is unknown, expired or already resolved")
}

func TestServeArtifactResolutionSingleUseSurvivesTheMessageStore(t *testing.T) {
	test, _ := artifactTestIDP(t)

	store := &failingArtifactStore{MemoryArtifactStore: newTestArtifactStore(0), deleteErr: errors.New("store down")}
	test.Store().ArtifactStore = store

	replay := newRecordingReplayStore()
	test.Store().ReplayStore = replay

	artifact, authnRequestID := issueTestArtifact(t, test, &test.SP)
	before := replay.calls()

	r, id := artifactResolvePost(t, &test.SP, artifact, nil)
	assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)
	assert.Equal(t, store.Len(), 1)

	parsed, err := saml.ParseArtifact(artifact)
	require.NoError(t, err)
	require.Equal(t, replay.calls(), before+1)
	assert.Equal(t, replay.keys[before], test.IDP.artifactKey(context.Background(), parsed))
	assert.True(t, replay.expiries[before].Equal(testNow().Add(saml.DefaultArtifactLifetime+timeutil.DefaultMaxClockSkew)))

	other := *cloneIDP(&test.IDP)

	r, id = artifactResolvePost(t, &test.SP, artifact, nil)
	w := httptest.NewRecorder()
	other.ServeArtifactResolution(w, r)
	assertEmptyArtifactResponse(t, w, id)
}

func TestServeArtifactResolutionConcurrentResolvesGiveOneMessage(t *testing.T) {
	test, _ := artifactTestIDP(t)

	artifact, _ := issueTestArtifact(t, test, &test.SP)

	const workers = 16

	requests := make([]*http.Request, workers)
	recorders := make([]*httptest.ResponseRecorder, workers)

	for i := range requests {
		requests[i], _ = artifactResolvePost(t, &test.SP, artifact, nil)
	}

	var wg sync.WaitGroup

	for i := range requests {
		wg.Go(func() {
			recorders[i] = serveArtifactResolution(test, requests[i])
		})
	}

	wg.Wait()

	resolved := 0

	for _, w := range recorders {
		response, message := artifactResponse(t, w)
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)

		if message != nil {
			resolved++
		}
	}

	assert.Equal(t, resolved, 1)
}

func TestServeArtifactResolutionRefusesAnotherServiceProvider(t *testing.T) {
	test, logs := artifactTestIDP(t)
	b := soapLogoutServiceProviderB(t, test)

	artifact, _ := issueTestArtifact(t, test, &test.SP)

	r, id := artifactResolvePost(t, b, artifact, nil)
	assertEmptyArtifactResponse(t, serveArtifactResolution(test, r), id)
	assert.Contains(t, logs.String(),
		"https://sp-b.example.com/saml2/metadata sent an artifact that was issued for https://sp.example.com/saml2/metadata")

	r, id = artifactResolvePost(t, &test.SP, artifact, nil)
	assertEmptyArtifactResponse(t, serveArtifactResolution(test, r), id)
	assert.Equal(t, test.Store().loadDefaultArtifactStore().Len(), 0)

	artifact, authnRequestID := issueTestArtifact(t, test, b)
	r, id = artifactResolvePost(t, b, artifact, nil)
	assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)
}

func TestServeArtifactResolutionExpiredArtifact(t *testing.T) {
	testCases := []struct {
		name string
		have func() ArtifactStore
	}{
		{name: "StoreForgets", have: func() ArtifactStore { return newTestArtifactStore(0) }},
		{name: "StoreKeeps", have: func() ArtifactStore { return &keepingArtifactStore{entries: map[string]ArtifactEntry{}} }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := artifactTestIDP(t)
			test.Store().ArtifactStore = tc.have()

			advance := replayTestClock(t)

			first, authnRequestID := issueTestArtifact(t, test, &test.SP)
			second, _ := issueTestArtifact(t, test, &test.SP)

			advance(saml.DefaultArtifactLifetime - time.Second)

			r, id := artifactResolvePost(t, &test.SP, first, nil)
			assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)

			advance(time.Second)

			r, id = artifactResolvePost(t, &test.SP, second, nil)
			assertEmptyArtifactResponse(t, serveArtifactResolution(test, r), id)
		})
	}
}

func TestServeArtifactResolutionEmptyResponses(t *testing.T) {
	type fixture struct {
		test     *IdentityProviderTest
		artifact string
	}

	otherIssuer := saml.Artifact{SourceID: saml.ArtifactSourceID("https://other-idp.example.com/metadata")}
	unknown := saml.Artifact{SourceID: saml.ArtifactSourceID("https://idp.example.com/saml/metadata"), MessageHandle: [20]byte{1, 2, 3}}

	testCases := []struct {
		name           string
		have           func(t *testing.T, f *fixture) (*http.Request, string)
		expectedUsable bool
		expectedLogged string
	}{
		{
			name: "UnknownArtifact",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				return artifactResolvePost(t, &f.test.SP, unknown.String(), nil)
			},
			expectedUsable: true,
			expectedLogged: "unknown, expired or already resolved",
		},
		{
			name: "ArtifactOfAnotherIssuer",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				return artifactResolvePost(t, &f.test.SP, otherIssuer.String(), nil)
			},
			expectedUsable: true,
			expectedLogged: "this identity provider did not issue",
		},
		{
			name: "ArtifactWithAnotherEndpointIndex",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				artifact, err := saml.ParseArtifact(f.artifact)
				require.NoError(t, err)

				artifact.EndpointIndex = 1

				return artifactResolvePost(t, &f.test.SP, artifact.String(), nil)
			},
			expectedUsable: true,
			expectedLogged: "this identity provider did not issue",
		},
		{
			name: "MalformedArtifact",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				return artifactResolvePost(t, &f.test.SP, "AAQAAA==", nil)
			},
			expectedUsable: true,
			expectedLogged: "malformed artifact",
		},
		{
			name: "NoArtifact",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				return artifactResolvePost(t, &f.test.SP, "", nil)
			},
			expectedUsable: true,
			expectedLogged: "malformed artifact",
		},
		{
			name: "Unsigned",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				unsigned := *cloneSP(&f.test.SP)
				spConfig(&unsigned).SignatureMethod = ""
				spConfig(&unsigned).SendUnsignedAuthnRequests = true

				return artifactResolvePost(t, &unsigned, f.artifact, nil)
			},
			expectedUsable: true,
			expectedLogged: "the requester is not authenticated: the message is not signed",
		},
		{
			name: "SignedWithAnotherKey",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				forger := *cloneSP(&f.test.SP)
				spConfig(&forger).Key, spConfig(&forger).Certificate = propagationServiceProviderKey(t)

				return artifactResolvePost(t, &forger, f.artifact, nil)
			},
			expectedUsable: true,
			expectedLogged: "the requester is not authenticated: invalid message signature",
		},
		{
			name: "ChangedAfterItWasSigned",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				request, err := f.test.SP.MakeArtifactResolveRequest(context.Background(), "", unknown.String())
				require.NoError(t, err)

				el := request.Element()
				el.FindElement("./Artifact").SetText(f.artifact)

				return artifactSOAPPost(soapLogoutEnvelope(t, el)), request.ID
			},
			expectedUsable: true,
			expectedLogged: "the requester is not authenticated: invalid message signature",
		},
		{
			name: "UnknownIssuer",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				stranger := *cloneSP(&f.test.SP)
				spConfig(&stranger).MetadataURL = mustParseURL("https://stranger.example.com/metadata")

				return artifactResolvePost(t, &stranger, f.artifact, nil)
			},
			expectedUsable: true,
			expectedLogged: "the requester is not authenticated: the service provider is unknown",
		},
		{
			name: "ExpiredRequest",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				return artifactResolvePost(t, &f.test.SP, f.artifact, func(request *saml.ArtifactResolve) {
					request.IssueInstant = saml.RelaxedTime{Time: testNow().Add(-saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}
				})
			},
			expectedUsable: true,
			expectedLogged: "expired at",
		},
		{
			name: "RequestFromTheFuture",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				return artifactResolvePost(t, &f.test.SP, f.artifact, func(request *saml.ArtifactResolve) {
					request.IssueInstant = saml.RelaxedTime{Time: testNow().Add(timeutil.DefaultMaxClockSkew + time.Second)}
				})
			},
			expectedUsable: true,
			expectedLogged: "issued in the future",
		},
		{
			name: "AnotherDestination",
			have: func(t *testing.T, f *fixture) (*http.Request, string) {
				return artifactResolvePost(t, &f.test.SP, f.artifact, func(request *saml.ArtifactResolve) {
					request.Destination = "https://idp.example.com/saml/slo/soap"
				})
			},
			expectedUsable: true,
			expectedLogged: "has the destination",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, logs := artifactTestIDP(t)

			replay := newRecordingReplayStore()
			test.Store().ReplayStore = replay

			artifact, authnRequestID := issueTestArtifact(t, test, &test.SP)
			recorded := replay.calls()

			r, id := tc.have(t, &fixture{test: test, artifact: artifact})

			assertEmptyArtifactResponse(t, serveArtifactResolution(test, r), id)
			assert.Contains(t, logs.String(), tc.expectedLogged)

			assert.Equal(t, replay.calls(), recorded)

			r, id = artifactResolvePost(t, &test.SP, artifact, nil)

			if tc.expectedUsable {
				assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)
			} else {
				assertEmptyArtifactResponse(t, serveArtifactResolution(test, r), id)
			}
		})
	}
}

func TestServeArtifactResolutionErrorStatuses(t *testing.T) {
	t.Run("NotAnArtifactResolve", func(t *testing.T) {
		test, _ := artifactTestIDP(t)

		el, id := soapLogoutRequestElement(t, &test.SP, nil)

		w := serveArtifactResolution(test, artifactSOAPPost(soapLogoutEnvelope(t, el)))
		assertArtifactResponseStatus(t, w, id, saml.StatusRequester, saml.StatusRequestUnsupported)
	})

	testCases := []struct {
		name           string
		have, expected string
	}{
		{"TooHigh", "3.0", saml.StatusRequestVersionTooHigh},
		{"TooLow", "1.1", saml.StatusRequestVersionTooLow},
		{"UnknownMinor", "2.1", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := artifactTestIDP(t)
			artifact, authnRequestID := issueTestArtifact(t, test, &test.SP)

			r, id := artifactResolvePost(t, &test.SP, artifact, func(request *saml.ArtifactResolve) { request.Version = tc.have })
			assertArtifactResponseStatus(t, serveArtifactResolution(test, r), id, saml.StatusVersionMismatch, tc.expected)

			r, id = artifactResolvePost(t, &test.SP, artifact, nil)
			assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)
		})
	}

	t.Run("NoIssuer", func(t *testing.T) {
		test, logs := artifactTestIDP(t)
		artifact, _ := issueTestArtifact(t, test, &test.SP)

		r, id := artifactResolvePost(t, &test.SP, artifact, func(request *saml.ArtifactResolve) { request.Issuer = nil })
		assertArtifactResponseStatus(t, serveArtifactResolution(test, r), id, saml.StatusRequester, "")

		assert.False(t, strings.Contains(logs.String(), id))
		assert.False(t, strings.Contains(logs.String(), artifact))
	})

	t.Run("IssuerOfAnotherFormat", func(t *testing.T) {
		test, _ := artifactTestIDP(t)
		artifact, _ := issueTestArtifact(t, test, &test.SP)

		r, id := artifactResolvePost(t, &test.SP, artifact, func(request *saml.ArtifactResolve) {
			request.Issuer.Format = string(saml.UnspecifiedNameIDFormat)
		})
		assertArtifactResponseStatus(t, serveArtifactResolution(test, r), id, saml.StatusRequester, "")
	})

	t.Run("InvalidID", func(t *testing.T) {
		test, logs := artifactTestIDP(t)
		artifact, _ := issueTestArtifact(t, test, &test.SP)

		r, _ := artifactResolvePost(t, &test.SP, artifact, func(request *saml.ArtifactResolve) { request.ID = "an id" })

		assertArtifactResponseStatus(t, serveArtifactResolution(test, r), "", saml.StatusRequester, "")
		assert.False(t, strings.Contains(logs.String(), "an id"))
	})

	t.Run("TooLarge", func(t *testing.T) {
		test, _ := artifactTestIDP(t)

		r, id := artifactResolvePost(t, &test.SP, strings.Repeat("A", samlcore.MaxAuthnRequestSize), nil)
		assertArtifactResponseStatus(t, serveArtifactResolution(test, r), id, saml.StatusRequester, "")
	})

	t.Run("ServiceProviderLookupFails", func(t *testing.T) {
		test, logs := artifactTestIDP(t)
		artifact, _ := issueTestArtifact(t, test, &test.SP)

		test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
			GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) {
				return nil, errors.New("database down")
			},
		}

		r, id := artifactResolvePost(t, &test.SP, artifact, nil)
		w := serveArtifactResolution(test, r)
		assertArtifactResponseStatus(t, w, id, saml.StatusResponder, "")

		assert.False(t, strings.Contains(w.Body.String(), "database down"))
		assert.Contains(t, logs.String(), "database down")
	})

	t.Run("ArtifactStoreFails", func(t *testing.T) {
		test, _ := artifactTestIDP(t)

		store := &failingArtifactStore{MemoryArtifactStore: newTestArtifactStore(0)}
		test.Store().ArtifactStore = store

		artifact, authnRequestID := issueTestArtifact(t, test, &test.SP)

		store.getErr = errors.New("store down")

		r, id := artifactResolvePost(t, &test.SP, artifact, nil)
		w := serveArtifactResolution(test, r)
		assertArtifactResponseStatus(t, w, id, saml.StatusResponder, "")
		assert.False(t, strings.Contains(w.Body.String(), "store down"))

		store.getErr = nil

		r, id = artifactResolvePost(t, &test.SP, artifact, nil)
		assertResolvedArtifactResponse(t, serveArtifactResolution(test, r), id, authnRequestID)
	})

	t.Run("ReplayStoreFails", func(t *testing.T) {
		test, _ := artifactTestIDP(t)

		replay := newRecordingReplayStore()
		test.Store().ReplayStore = replay

		artifact, _ := issueTestArtifact(t, test, &test.SP)

		replay.err = errors.New("replay store down")

		r, id := artifactResolvePost(t, &test.SP, artifact, nil)
		w := serveArtifactResolution(test, r)
		assertArtifactResponseStatus(t, w, id, saml.StatusResponder, "")
		assert.False(t, strings.Contains(w.Body.String(), "replay store down"))
	})

	t.Run("StoredMessageIsNotXML", func(t *testing.T) {
		test, _ := artifactTestIDP(t)

		artifact := saml.Artifact{SourceID: saml.ArtifactSourceID(test.Config().MetadataURL.String()), MessageHandle: [20]byte{9}}

		require.NoError(t, test.IDP.artifactStore(context.Background()).SaveArtifact(context.Background(), test.IDP.artifactKey(context.Background(), artifact), ArtifactEntry{
			ServiceProviderEntityID: spConfig(&test.SP).MetadataURL.String(),
			Message:                 []byte("not xml <"),
			Expires:                 testNow().Add(time.Minute),
		}))

		r, id := artifactResolvePost(t, &test.SP, artifact.String(), nil)
		assertArtifactResponseStatus(t, serveArtifactResolution(test, r), id, saml.StatusResponder, "")
	})
}

func TestServeArtifactResolutionFaults(t *testing.T) {
	test, _ := artifactTestIDP(t)

	r := artifactSOAPPost([]byte("<not-soap/>"))
	w := serveArtifactResolution(test, r)
	assert.Equal(t, soapFaultCode(t, w), "soapenv:Client")

	r, _ = artifactResolvePost(t, &test.SP, saml.Artifact{}.String(), nil)
	r.Header.Set("Content-Type", "application/json")
	assert.Equal(t, soapFaultCode(t, serveArtifactResolution(test, r)), "soapenv:Client")

	r = httptest.NewRequest(http.MethodGet, artifactTestURL, nil)
	w = serveArtifactResolution(test, r)
	assert.Equal(t, w.Code, http.StatusMethodNotAllowed)
	assert.Equal(t, w.Header().Get("Allow"), http.MethodPost)

	test.Config().SigningKeys[0].Signer = nil

	r, _ = artifactResolvePost(t, &test.SP, saml.Artifact{}.String(), nil)
	assert.Equal(t, soapFaultCode(t, serveArtifactResolution(test, r)), "soapenv:Server")
}

func TestArtifactEndToEnd(t *testing.T) {
	t.Run("FormEncryptedAssertion", func(t *testing.T) {
		test, logs := artifactTestIDP(t)

		artifactEndToEnd(t, test, logs)
	})

	t.Run("RedirectEncryptedAssertion", func(t *testing.T) {
		test, logs := artifactTestIDP(t)
		test.Config().ArtifactRedirectEncoding = true

		artifactEndToEnd(t, test, logs)
	})

	t.Run("FormSignedAssertion", func(t *testing.T) {
		test, logs := artifactTestIDP(t)

		sp := &test.SP

		test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
			GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
				if serviceProviderID != spConfig(sp).MetadataURL.String() {
					return nil, os.ErrNotExist
				}

				metadata := sp.Metadata(context.Background())

				descriptor := &metadata.SPSSODescriptors[0]
				descriptor.KeyDescriptors = slices.DeleteFunc(descriptor.KeyDescriptors, func(key saml.KeyDescriptor) bool {
					return key.Use != "signing"
				})
				assert.Len(t, descriptor.KeyDescriptors, 1)

				return metadata, nil
			},
		}

		artifactEndToEnd(t, test, logs)
	})
}

type storageWithoutArtifacts struct {
	*Store
}

func (storageWithoutArtifacts) GetArtifactStore(context.Context) ArtifactStore { return nil }

func artifactTestIDP(t *testing.T) (*IdentityProviderTest, *bytes.Buffer) {
	t.Helper()

	test := signatureTestIDP(t)
	useSession(test)

	previousRand, previousEncryptionRand := saml.RandReader, xmlenc.RandReader

	t.Cleanup(func() { saml.RandReader, xmlenc.RandReader = previousRand, previousEncryptionRand })

	saml.RandReader, xmlenc.RandReader = rand.Reader, rand.Reader

	logs := &bytes.Buffer{}

	test.Config().ArtifactResolutionURL = mustParseURL(artifactTestURL)
	test.Config().Observer = logObserver(logs)
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())

	return test, logs
}

func artifactSSO(t *testing.T, test *IdentityProviderTest, sp *samlsp.Provider, mutate func(*saml.AuthnRequest)) (*httptest.ResponseRecorder, string) {
	t.Helper()

	body := signedPostBody(t, sp, func(request *saml.AuthnRequest) {
		request.ProtocolBinding = saml.HTTPArtifactBinding

		if mutate != nil {
			mutate(request)
		}
	})

	return serveSSO(test, replayPostRequest(body, url.Values{"RelayState": {"relay state&"}})), authnRequestID(t, body)
}

func redirectedArtifact(t *testing.T, w *httptest.ResponseRecorder) (*url.URL, string) {
	t.Helper()

	require.Equal(t, w.Code, http.StatusFound, "body: %s", w.Body.String())
	assert.Equal(t, w.Header().Get("Cache-Control"), "no-cache, no-store")
	assert.Equal(t, w.Header().Get("Pragma"), "no-cache")

	location, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)

	artifact := location.Query().Get("SAMLart")
	require.True(t, artifact != "")

	return location, artifact
}

func postedArtifact(t *testing.T, w *httptest.ResponseRecorder) url.Values {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())
	assert.Equal(t, w.Header().Get("Location"), "")
	assert.Equal(t, w.Header().Get("Cache-Control"), "no-cache, no-store")
	assert.Equal(t, w.Header().Get("Pragma"), "no-cache")

	body := w.Body.String()
	form := url.Values{}

	for _, name := range []string{"SAMLart", "RelayState"} {
		marker := `<input type="hidden" name="` + name + `" value="`

		_, after, ok := strings.Cut(body, marker)
		if !ok {
			continue
		}

		value, _, _ := strings.Cut(after, `"`)
		form.Set(name, html.UnescapeString(value))
	}

	require.True(t, form.Get("SAMLart") != "", "body: %s", body)

	return form
}

func issueTestArtifact(t *testing.T, test *IdentityProviderTest, sp *samlsp.Provider) (string, string) {
	t.Helper()

	w, id := artifactSSO(t, test, sp, nil)

	if test.Config().ArtifactRedirectEncoding {
		_, artifact := redirectedArtifact(t, w)

		return artifact, id
	}

	return postedArtifact(t, w).Get("SAMLart"), id
}

func artifactResolvePost(t *testing.T, sp *samlsp.Provider, artifact string, mutate func(*saml.ArtifactResolve)) (*http.Request, string) {
	t.Helper()

	unsigned := *cloneSP(sp)
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil
	request, err := unsigned.MakeArtifactResolveRequest(context.Background(), "", artifact)
	require.NoError(t, err)

	if mutate != nil {
		mutate(request)
	}

	if spConfig(sp).SignatureMethod != "" {
		require.NoError(t, sp.SignArtifactResolve(context.Background(), request))
	}

	return artifactSOAPPost(soapLogoutEnvelope(t, request.Element())), request.ID
}

func artifactSOAPPost(body []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, artifactTestURL, bytes.NewReader(body))
	r.Header.Set("Content-Type", "text/xml")

	return r
}

func serveArtifactResolution(test *IdentityProviderTest, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	test.IDP.ServeArtifactResolution(w, r)

	return w
}

func artifactResponse(t *testing.T, w *httptest.ResponseRecorder) (*saml.ArtifactResponse, *etree.Element) {
	t.Helper()

	require.Equal(t, w.Code, http.StatusOK, "body: %s", w.Body.String())

	envelope := soapTestParseResponse(t, w)

	var body *etree.Element

	for _, child := range envelope.ChildElements() {
		if child.Tag == "Body" && child.NamespaceURI() == xmlutil.SOAPEnvelopeNS {
			body = child
		}
	}

	require.NotNil(t, body)
	require.Len(t, body.ChildElements(), 1)

	el := samlcore.DetachSOAPBodyChild(body.ChildElements()[0])
	require.Equal(t, el.Tag, "ArtifactResponse")

	names := make([]string, 0, 4)
	for _, child := range el.ChildElements() {
		names = append(names, child.Tag)
	}

	require.True(t, len(names) >= 3)
	assert.Equal(t, names[:3], []string{"Issuer", "Signature", "Status"})

	verified, err := sigverify.VerifyEnveloped(el, sigverify.CertificateKeys([]*x509.Certificate{mustParseCertificate(golden.Get(t, "keys/idp_cert.pem"))}), anySignaturePolicy)
	require.NoError(t, err)

	response := &saml.ArtifactResponse{}
	require.NoError(t, samlcore.UnmarshalElement(verified, response))

	assert.Equal(t, response.Version, "2.0")
	require.NotNil(t, response.Issuer)
	assert.Equal(t, response.Issuer.Value, "https://idp.example.com/saml/metadata")
	assert.True(t, statusSaysNothingOfTheRequest(response.Status))
	assert.Equal(t, verified.SelectAttrValue("Destination", ""), "")

	var message *etree.Element

	for _, child := range verified.ChildElements() {
		if child.Tag == "Issuer" || child.Tag == "Status" {
			continue
		}

		require.True(t, message == nil, "more than one message")

		message = child
	}

	return response, message
}

func assertEmptyArtifactResponse(t *testing.T, w *httptest.ResponseRecorder, id string) {
	t.Helper()

	response, message := artifactResponse(t, w)

	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	assert.Nil(t, response.Status.StatusCode.StatusCode)
	assert.True(t, message == nil, "the response has a message")
}

func assertResolvedArtifactResponse(t *testing.T, w *httptest.ResponseRecorder, id, inResponseTo string) *etree.Element {
	t.Helper()

	response, message := artifactResponse(t, w)

	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, saml.StatusSuccess)
	require.True(t, message != nil, "the response has no message")
	assert.Equal(t, message.Tag, "Response")
	assert.Equal(t, message.SelectAttrValue("InResponseTo", ""), inResponseTo)
	require.NotNil(t, response.Response)
	assert.Equal(t, response.Response.Status.StatusCode.Value, saml.StatusSuccess)

	return message
}

func assertArtifactResponseStatus(t *testing.T, w *httptest.ResponseRecorder, id, top, second string) {
	t.Helper()

	response, message := artifactResponse(t, w)

	assert.Equal(t, response.InResponseTo, id)
	assert.Equal(t, response.Status.StatusCode.Value, top)

	if second == "" {
		assert.Nil(t, response.Status.StatusCode.StatusCode)
	} else {
		require.NotNil(t, response.Status.StatusCode.StatusCode)
		assert.Equal(t, response.Status.StatusCode.StatusCode.Value, second)
	}

	assert.True(t, message == nil, "the response has a message")
}

func artifactACSMetadata(test *IdentityProviderTest, endpoints ...saml.IndexedEndpoint) {
	sp := *cloneSP(&test.SP)

	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			if serviceProviderID != spConfig(&sp).MetadataURL.String() {
				return nil, os.ErrNotExist
			}

			metadata := sp.Metadata(context.Background())
			metadata.SPSSODescriptors[0].AssertionConsumerServices = endpoints

			return metadata, nil
		},
	}
}

type failingArtifactStore struct {
	*MemoryArtifactStore
	saveErr, getErr, deleteErr error
	deleted                    []string
}

func (s *failingArtifactStore) SaveArtifact(ctx context.Context, key string, entry ArtifactEntry) error {
	if s.saveErr != nil {
		return s.saveErr
	}

	return s.MemoryArtifactStore.SaveArtifact(ctx, key, entry)
}

func (s *failingArtifactStore) GetArtifact(ctx context.Context, key string) (*ArtifactEntry, error) {
	if s.getErr != nil {
		return nil, s.getErr
	}

	return s.MemoryArtifactStore.GetArtifact(ctx, key)
}

func (s *failingArtifactStore) DeleteArtifact(ctx context.Context, key string) error {
	s.deleted = append(s.deleted, key)

	if s.deleteErr != nil {
		return s.deleteErr
	}

	return s.MemoryArtifactStore.DeleteArtifact(ctx, key)
}

type keepingArtifactStore struct {
	mu      sync.Mutex
	entries map[string]ArtifactEntry
}

func (s *keepingArtifactStore) SaveArtifact(_ context.Context, key string, entry ArtifactEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.entries[key] = entry

	return nil
}

func (s *keepingArtifactStore) GetArtifact(_ context.Context, key string) (*ArtifactEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if entry, ok := s.entries[key]; ok {
		return &entry, nil
	}

	return nil, os.ErrNotExist
}

func (s *keepingArtifactStore) DeleteArtifact(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.entries, key)

	return nil
}

func artifactEndToEnd(t *testing.T, test *IdentityProviderTest, logs *bytes.Buffer) {
	t.Helper()

	server := httptest.NewTestServer(t, test.IDP.Handler(context.Background()))
	server.Start()

	test.Config().ArtifactResolutionURL = mustParseURL(server.URL + "/saml/artifact")
	server.Config.Handler = test.IDP.Handler(context.Background())
	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	spConfig(&test.SP).HTTPClient = server.Client()

	require.Equal(t, test.SP.GetArtifactBindingLocation(context.Background(), saml.SOAPBinding), server.URL+"/saml/artifact")

	request, err := test.SP.MakeAuthenticationRequest(context.Background(), test.SP.GetSSOBindingLocation(context.Background(), saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPArtifactBinding)
	require.NoError(t, err)

	redirect, err := test.SP.RedirectURL(context.Background(), request, "relay-state")
	require.NoError(t, err)

	w := serveSSO(test, httptest.NewRequest(http.MethodGet, redirect.String(), nil))

	var acs *http.Request

	if test.Config().ArtifactRedirectEncoding {
		location, _ := redirectedArtifact(t, w)
		acs = httptest.NewRequest(http.MethodGet, location.String(), nil)
	} else {
		acs = httptest.NewRequest(http.MethodPost, spConfig(&test.SP).AcsURL.String(), strings.NewReader(postedArtifact(t, w).Encode()))
		acs.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	require.NoError(t, acs.ParseForm())
	assert.Equal(t, acs.Form.Get("RelayState"), "relay-state")

	assertion, err := test.SP.ParseResponse(acs, []string{request.ID})
	if err != nil {
		if invalid, ok := errors.AsType[*samlsp.InvalidResponseError](err); ok {
			require.NoError(t, invalid.PrivateErr, "the service provider refused the response\nidentity provider log: %s", logs)
		}
	}

	require.NoError(t, err)
	require.True(t, assertion.Assertion().Subject != nil && assertion.Assertion().Subject.NameID != nil)
	assert.Equal(t, assertion.Assertion().Issuer.Value, "https://idp.example.com/saml/metadata")

	require.Len(t, assertion.Assertion().Subject.SubjectConfirmations, 1)
	assert.Equal(t, assertion.Assertion().Subject.SubjectConfirmations[0].Method, samlcore.BearerSubjectConfirmationMethod)
	assert.Equal(t, assertion.Assertion().Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient, spConfig(&test.SP).AcsURL.String())
	assert.Equal(t, assertion.Assertion().Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo, request.ID)

	replayed := httptest.NewRequest(http.MethodGet, spConfig(&test.SP).AcsURL.String()+"?"+url.Values{"SAMLart": {acs.Form.Get("SAMLart")}}.Encode(), nil)
	require.NoError(t, replayed.ParseForm())

	_, err = test.SP.ParseResponse(replayed, []string{request.ID})
	require.ErrorIs(t, err, saml.ErrReplayed)
	assert.NotContains(t, logs.String(), "already resolved")

	spStore(&test.SP).ReplayStore = newTestReplayStore(0)

	_, err = test.SP.ParseResponse(replayed, []string{request.ID})
	require.Error(t, err)
	assert.NotErrorIs(t, err, saml.ErrReplayed)
	assert.Contains(t, logs.String(), "unknown, expired or already resolved")
}
