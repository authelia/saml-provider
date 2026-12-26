// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestServeAssertionURI(t *testing.T) {
	f := newURIFixture(t)
	stored := f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())
	before := elementString(t, stored)

	w := f.get("ID=" + queryTestStoredAssertionID)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "application/samlassertion+xml", w.Header().Get("Content-Type"))
	assertNoCache(t, w)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(w.Body.Bytes()))
	require.NotNil(t, doc.Root())
	assert.Equal(t, "Assertion", doc.Root().Tag)
	assert.Equal(t, before, elementString(t, doc.Root()), "it is returned as it was stored")

	assert.Equal(t, before, elementString(t, stored), "the stored assertion is not modified")
	assert.Nil(t, stored.Parent())
	assert.Equal(t, []string{queryTestStoredAssertionID}, f.store.gets)
	assert.Empty(t, f.store.saved)

	event := f.lastEvent(t)
	assert.Equal(t, saml.EventAssertionURI, event.Kind)
	assert.Equal(t, saml.OutcomeSuccess, event.Outcome)
	assert.Equal(t, spConfig(&f.test.SP).MetadataURL.String(), event.ServiceProvider)
	assert.True(t, event.Verified)
}

func TestServeAssertionURIMethod(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			f := newURIFixture(t)
			f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())

			w := f.do(method, "ID="+queryTestStoredAssertionID)

			assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
			assert.Equal(t, http.MethodGet, w.Header().Get("Allow"))
			assert.Equal(t, 0, f.authenticator.calls)
			assert.Empty(t, f.store.gets)
			assert.Equal(t, saml.OutcomeFailure, f.lastEvent(t).Outcome)
		})
	}
}

func TestServeAssertionURIQuery(t *testing.T) {
	for _, rawQuery := range []string{"", "ID=", "ID=%20", "ID=a&ID=b", "ID=a&x=1", "id=" + queryTestStoredAssertionID} {
		t.Run(rawQuery, func(t *testing.T) {
			f := newURIFixture(t)
			f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())

			w := f.get(rawQuery)

			assert.Equal(t, http.StatusBadRequest, w.Code)
			assertNoCache(t, w)
			assert.Empty(t, w.Body.String())
			assert.Equal(t, 0, f.authenticator.calls)
			assert.Empty(t, f.store.gets)
			assert.Equal(t, saml.OutcomeFailure, f.lastEvent(t).Outcome)
		})
	}

	t.Run("WhitespaceIsCollapsed", func(t *testing.T) {
		f := newURIFixture(t)
		f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())

		w := f.get("ID=%20" + queryTestStoredAssertionID + "%20")

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, []string{queryTestStoredAssertionID}, f.store.gets)
	})
}

func TestServeAssertionURIRequester(t *testing.T) {
	testCases := []struct {
		name       string
		haveSetup  func(f *uriFixture)
		expected   int
		haveLookup bool
	}{
		{
			name:      "NotAuthenticated",
			haveSetup: func(f *uriFixture) { f.authenticator.entityID = "" },
			expected:  http.StatusForbidden,
		},
		{
			name:      "AuthenticatorFails",
			haveSetup: func(f *uriFixture) { f.authenticator.entityID, f.authenticator.err = "", errors.New("boom") },
			expected:  http.StatusInternalServerError,
		},
		{
			name:      "UnknownServiceProvider",
			haveSetup: func(f *uriFixture) { f.authenticator.entityID = queryTestUnknownIssuerID },
			expected:  http.StatusForbidden,
		},
		{
			name:      "ServiceProviderLookupFails",
			haveSetup: func(f *uriFixture) { f.providerErr = errors.New("boom") },
			expected:  http.StatusInternalServerError,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newURIFixture(t)
			f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())
			tc.haveSetup(f)

			w := f.get("ID=" + queryTestStoredAssertionID)

			assert.Equal(t, tc.expected, w.Code)
			assertNoCache(t, w)
			assert.Empty(t, w.Body.String())
			assert.Equal(t, 1, f.authenticator.calls)
			assert.Empty(t, f.store.gets, "the store is not asked for an unauthenticated requester")

			event := f.lastEvent(t)
			assert.Equal(t, saml.OutcomeFailure, event.Outcome)
			assert.False(t, event.Verified)
		})
	}
}

func TestServeAssertionURIExpiredMetadata(t *testing.T) {
	f := newURIFixture(t)
	f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())
	f.metadata = func(metadata *saml.EntityDescriptor) {
		stripEncryptionKeys(metadata)
		metadata.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}
	}

	w := f.get("ID=" + queryTestStoredAssertionID)

	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Empty(t, w.Body.String())
	assert.Empty(t, f.store.gets, "the store is not asked for a requester whose metadata has expired")

	events := f.observer.Events()
	require.Len(t, events, 2)
	assert.Equal(t, saml.EventMetadataExpired, events[0].Kind)
	assert.Equal(t, saml.EventAssertionURI, events[1].Kind)
	assert.Equal(t, saml.OutcomeFailure, events[1].Outcome)
	assert.False(t, events[1].Verified)
	assert.ErrorIs(t, events[1].Err, saml.ErrUnknownServiceProvider)
	assert.ErrorIs(t, events[1].Err, saml.ErrServiceProviderMetadataExpired)
}

func TestServeAssertionURIWriteFails(t *testing.T) {
	f := newURIFixture(t)
	f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())

	w := failingResponseWriter{httptest.NewRecorder()}
	f.test.IDP.ServeAssertionURI(w, httptest.NewRequest(http.MethodGet, assertionURITestURL+"?ID="+queryTestStoredAssertionID, nil))

	assert.Equal(t, http.StatusOK, w.Code, "the status was sent before the body failed")

	event := f.lastEvent(t)
	assert.Equal(t, saml.EventAssertionURI, event.Kind)
	assert.Equal(t, saml.OutcomeFailure, event.Outcome)
	assert.True(t, event.Verified)
	require.Error(t, event.Err)
	assert.ErrorContains(t, errors.Unwrap(event.Err), "connection reset")
}

func TestServeAssertionURIHidesOtherServiceProviders(t *testing.T) {
	answer := func(t *testing.T, setup func(f *uriFixture)) *httptest.ResponseRecorder {
		t.Helper()

		f := newURIFixture(t)
		setup(f)

		w := f.get("ID=" + queryTestStoredAssertionID)
		assert.Equal(t, saml.OutcomeFailure, f.lastEvent(t).Outcome)

		return w
	}

	unknown := answer(t, func(*uriFixture) {})
	require.Equal(t, http.StatusNotFound, unknown.Code)
	assertNoCache(t, unknown)

	testCases := []struct {
		name string
		have func(f *uriFixture)
	}{
		{
			name: "IssuedToAnotherServiceProvider",
			have: func(f *uriFixture) {
				f.storeAssertion(t, queryTestStoredAssertionID, queryTestOtherProviderID)
			},
		},
		{
			name: "StoreReturnsAnotherAssertion",
			have: func(f *uriFixture) {
				other := f.storeAssertion(t, "id-else", spConfig(&f.test.SP).MetadataURL.String())
				f.store.assertions[queryTestStoredAssertionID] = &StoredAssertion{ServiceProvider: spConfig(&f.test.SP).MetadataURL.String(), Assertion: other, NotOnOrAfter: testNow()}
			},
		},
		{
			name: "StoreReturnsSomethingThatIsNotAnAssertion",
			have: func(f *uriFixture) {
				el := etree.NewElement("saml:Response")
				el.CreateAttr("xmlns:saml", samlcore.SamlAssertionNS)
				el.CreateAttr("ID", queryTestStoredAssertionID)
				f.store.assertions = map[string]*StoredAssertion{queryTestStoredAssertionID: {ServiceProvider: spConfig(&f.test.SP).MetadataURL.String(), Assertion: el, NotOnOrAfter: testNow()}}
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			w := answer(t, tc.have)

			assert.Equal(t, unknown.Code, w.Code)
			assert.Equal(t, unknown.Header(), w.Header())
			assert.Equal(t, unknown.Body.String(), w.Body.String())
		})
	}

	t.Run("StoreFails", func(t *testing.T) {
		w := answer(t, func(f *uriFixture) { f.store.getErr = errors.New("boom") })
		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

func TestServeAssertionURIRefusesWhenEncrypted(t *testing.T) {
	policy := func(encryption saml.AssertionEncryption) func(f *uriFixture) {
		return func(f *uriFixture) {
			f.test.Config().IssuancePolicy = DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{
				spConfig(&f.test.SP).MetadataURL.String(): {AssertionEncryption: &encryption},
			}}
		}
	}

	keepKeys := func(f *uriFixture) { f.metadata = nil }
	sentEncrypted := func(f *uriFixture) { f.store.assertions[queryTestStoredAssertionID].Encrypted = true }

	testCases := []struct {
		name     string
		have     []func(f *uriFixture)
		expected int
	}{
		{name: "DefaultPolicyWithAnEncryptionKey", have: []func(*uriFixture){keepKeys}, expected: http.StatusForbidden},
		{name: "RequiredEncryptionWithoutAKey", have: []func(*uriFixture){policy(saml.RequireAssertionEncryption)}, expected: http.StatusForbidden},
		{name: "NoAssertionEncryptionWithAKey", have: []func(*uriFixture){keepKeys, policy(saml.NoAssertionEncryption)}, expected: http.StatusOK},
		{name: "SentEncryptedNowNoAssertionEncryptionWithAKey", have: []func(*uriFixture){sentEncrypted, keepKeys, policy(saml.NoAssertionEncryption)}, expected: http.StatusForbidden},
		{name: "SentEncryptedNowWithoutAKey", have: []func(*uriFixture){sentEncrypted}, expected: http.StatusForbidden},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newURIFixture(t)
			f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())

			for _, setup := range tc.have {
				setup(f)
			}

			w := f.get("ID=" + queryTestStoredAssertionID)

			assert.Equal(t, tc.expected, w.Code)

			if tc.expected != http.StatusOK {
				assert.NotContains(t, w.Body.String(), queryTestStoredAssertionID)
				assert.Equal(t, saml.OutcomeFailure, f.lastEvent(t).Outcome)
			}
		})
	}
}

func TestServeAssertionURIDisabled(t *testing.T) {
	testCases := []struct {
		name string
		have func(f *uriFixture)
	}{
		{name: "NoStore", have: func(f *uriFixture) { f.test.Store().AssertionStore = nil }},
		{name: "NoAuthenticator", have: func(f *uriFixture) { f.test.Config().URIRequesterAuthenticator = nil }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newURIFixture(t)
			f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())
			tc.have(f)

			w := f.get("ID=" + queryTestStoredAssertionID)

			assert.Equal(t, http.StatusNotFound, w.Code)
			assert.False(t, strings.Contains(w.Body.String(), queryTestStoredAssertionID))
			assert.Equal(t, 0, f.authenticator.calls)
			assert.Empty(t, f.store.gets)
		})
	}
}

func TestAssertionURIMetadata(t *testing.T) {
	soap := saml.Endpoint{Binding: saml.SOAPBinding, Location: assertionIDRequestTestURL}
	uri := saml.Endpoint{Binding: saml.URIBinding, Location: assertionURITestURL}

	services := func(t *testing.T, f *uriFixture) [][]saml.Endpoint {
		t.Helper()

		metadata := f.test.IDP.Metadata(context.Background())
		require.Len(t, metadata.AttributeAuthorityDescriptors, 1)
		require.Len(t, metadata.AuthnAuthorityDescriptors, 1)

		return [][]saml.Endpoint{
			metadata.IDPSSODescriptors[0].AssertionIDRequestServices,
			metadata.AttributeAuthorityDescriptors[0].AssertionIDRequestServices,
			metadata.AuthnAuthorityDescriptors[0].AssertionIDRequestServices,
		}
	}

	testCases := []struct {
		name     string
		setup    func(f *uriFixture)
		expected []saml.Endpoint
	}{
		{name: "Both", setup: func(*uriFixture) {}, expected: []saml.Endpoint{soap, uri}},
		{name: "URIOnly", setup: func(f *uriFixture) { f.test.Config().AssertionIDRequestServiceURL = url.URL{} }, expected: []saml.Endpoint{uri}},
		{name: "NoAuthenticator", setup: func(f *uriFixture) { f.test.Config().URIRequesterAuthenticator = nil }, expected: []saml.Endpoint{soap}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newURIFixture(t)
			tc.setup(f)

			for _, endpoints := range services(t, f) {
				assert.Equal(t, tc.expected, endpoints)
			}
		})
	}
}

func TestHandlerServesAssertionURI(t *testing.T) {
	get := func(t *testing.T, f *uriFixture, location string) *httptest.ResponseRecorder {
		t.Helper()

		w := httptest.NewRecorder()
		f.test.IDP.Handler(context.Background()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, location+"?ID="+queryTestStoredAssertionID, nil))

		return w
	}

	t.Run("OwnPath", func(t *testing.T) {
		f := newURIFixture(t)
		f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())

		w := get(t, f, assertionURITestURL)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, assertionURIContentType, w.Header().Get("Content-Type"))
	})

	t.Run("SharedPath", func(t *testing.T) {
		f := newURIFixture(t)
		f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())
		f.test.Config().AssertionURIURL = mustParseURL(assertionIDRequestTestURL)

		w := get(t, f, assertionIDRequestTestURL)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, assertionURIContentType, w.Header().Get("Content-Type"))

		w = httptest.NewRecorder()
		message := signQueryElement(t, &f.test.SP, f.assertionIDRequest(queryTestStoredAssertionID).Element())
		f.test.IDP.Handler(context.Background()).ServeHTTP(w, queryPost(t, assertionIDRequestTestURL, message))

		response := f.answer(t, w)
		assertQueryStatus(t, response, saml.StatusSuccess, "")
		assert.Len(t, response.Assertions, 1)
	})

	t.Run("Disabled", func(t *testing.T) {
		f := newURIFixture(t)
		f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())
		f.test.Config().URIRequesterAuthenticator = nil

		w := get(t, f, assertionURITestURL)
		assert.Equal(t, http.StatusNotFound, w.Code)
	})
}

func TestServeAssertionURIIssuancePolicyFails(t *testing.T) {
	f := newURIFixture(t)
	f.storeAssertion(t, queryTestStoredAssertionID, spConfig(&f.test.SP).MetadataURL.String())
	f.test.Config().IssuancePolicy = issuancePolicyFunc(func(IssuanceRequest) (Issuance, error) {
		return Issuance{}, errors.New("boom")
	})

	w := f.get("ID=" + queryTestStoredAssertionID)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Empty(t, w.Body.String())

	event := f.lastEvent(t)
	assert.Equal(t, saml.OutcomeFailure, event.Outcome)
	assert.Equal(t, saml.ErrServerError.TopLevelField, event.Err.TopLevelField)
}

type testURIRequesterAuthenticator struct {
	entityID string
	err      error
	calls    int
}

func (a *testURIRequesterAuthenticator) AuthenticateURIRequester(_ context.Context, r *http.Request) (string, error) {
	if r == nil {
		panic("the authenticator must get the HTTP request")
	}

	a.calls++

	return a.entityID, a.err
}

type uriFixture struct {
	*queryFixture

	authenticator *testURIRequesterAuthenticator
	observer      *saml.RecordingObserver
}

func newURIFixture(t *testing.T) *uriFixture {
	t.Helper()

	f := &uriFixture{
		queryFixture:  newQueryFixture(t),
		authenticator: &testURIRequesterAuthenticator{},
		observer:      &saml.RecordingObserver{},
	}

	f.authenticator.entityID = spConfig(&f.test.SP).MetadataURL.String()
	f.test.Config().AssertionURIURL = mustParseURL(assertionURITestURL)
	f.test.Config().URIRequesterAuthenticator = f.authenticator
	f.test.Config().Observer = f.observer
	f.metadata = stripEncryptionKeys

	return f
}

func stripEncryptionKeys(metadata *saml.EntityDescriptor) {
	descriptor := &metadata.SPSSODescriptors[0]

	signing := descriptor.KeyDescriptors[:0]
	for _, keyDescriptor := range descriptor.KeyDescriptors {
		if keyDescriptor.Use == "signing" {
			signing = append(signing, keyDescriptor)
		}
	}

	descriptor.KeyDescriptors = signing
}

func (f *uriFixture) get(rawQuery string) *httptest.ResponseRecorder {
	return f.do(http.MethodGet, rawQuery)
}

func (f *uriFixture) do(method, rawQuery string) *httptest.ResponseRecorder {
	target := assertionURITestURL
	if rawQuery != "" {
		target += "?" + rawQuery
	}

	w := httptest.NewRecorder()
	f.test.IDP.ServeAssertionURI(w, httptest.NewRequest(method, target, nil))

	return w
}

func (f *uriFixture) lastEvent(t *testing.T) saml.Event {
	t.Helper()

	events := f.observer.Events()
	require.Len(t, events, 1)

	return events[0]
}

func assertNoCache(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()

	assert.Equal(t, "no-cache, no-store", w.Header().Get("Cache-Control"))
	assert.Equal(t, "no-cache", w.Header().Get("Pragma"))
}

type failingResponseWriter struct {
	*httptest.ResponseRecorder
}

func (failingResponseWriter) Write([]byte) (int, error) {
	return 0, errors.New("connection reset")
}
