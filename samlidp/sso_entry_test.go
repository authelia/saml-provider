// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestIDPInitiatedFindsServiceProviderBeforeSession(t *testing.T) {
	test := hardeningIDPWithSessionCheck(t)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp/whoami", nil)
	test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: "https://wrong.url/metadata", RelayState: "ThisIsTheRelayState"})

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestIDPInitiatedWrappedNotExistIsUnknownServiceProvider(t *testing.T) {
	test := hardeningIDPWithSessionCheck(t)
	test.Store().ServiceProviderProvider = wrappedNotExistProvider()

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp/whoami", nil)
	test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: "https://sp.example.com/saml2/metadata", RelayState: "ThisIsTheRelayState"})

	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestIDPValidateWrappedNotExistIsUnknownServiceProvider(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Store().ServiceProviderProvider = wrappedNotExistProvider()

	_, err := interopValidate(test, "")

	assert.True(t, errors.Is(err, saml.ErrUnknownServiceProvider), "%v", err)
}

func TestIDPSSORefusesOtherMethods(t *testing.T) {
	for _, method := range []string{http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		t.Run(method, func(t *testing.T) {
			test := hardeningIDPWithSessionCheck(t)

			w := httptest.NewRecorder()
			test.IDP.ServeSSO(w, httptest.NewRequest(method, "https://idp.example.com/saml/sso", nil))

			require.Equal(t, http.StatusMethodNotAllowed, w.Code)
			assert.Equal(t, "GET, POST", w.Header().Get("Allow"))
		})
	}
}

func TestIDPInitiatedReportsRefusalOfSessionProvider(t *testing.T) {
	test := issuanceTestIDP(t)

	var observer saml.RecordingObserver

	test.Config().Observer = &observer
	test.Config().SessionProvider = &mockSessionProvider{Err: saml.ErrRequestDenied}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp/whoami", nil)
	test.IDP.ServeIDPInitiated(w, r, IDPInitiatedRequest{ServiceProviderID: spConfig(&test.SP).MetadataURL.String()})

	assert.Equal(t, saml.ErrRequestDenied.HTTPStatus(), w.Code)
	assert.NotContains(t, w.Body.String(), "SAMLResponse")

	events := eventsOfKind(&observer, saml.EventIDPInitiatedSSO)
	require.Len(t, events, 1)
	assert.True(t, errors.Is(events[0].Err, saml.ErrRequestDenied), "%v", events[0].Err)
}

func wrappedNotExistProvider() *mockServiceProviderProvider {
	return &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			return nil, fmt.Errorf("cannot load service provider %s: %w", serviceProviderID, os.ErrNotExist)
		},
	}
}
