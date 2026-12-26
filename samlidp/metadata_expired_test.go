// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestIDPServiceProviderMetadataExpired(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Store().ServiceProviderProvider = expiredMetadataProvider(test)

	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/sso", nil)

	_, err := test.IDP.serviceProvider(r, spConfig(&test.SP).MetadataURL.String())
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.ErrorIs(t, err, saml.ErrServiceProviderMetadataExpired)
	assert.ErrorContains(t, err, spConfig(&test.SP).MetadataURL.String())

	_, err = test.IDP.serviceProvider(r, "https://unknown.example.com")
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.NotErrorIs(t, err, saml.ErrServiceProviderMetadataExpired)

	events := test.Events.Events()
	require.Len(t, events, 1)
	assert.Equal(t, saml.EventMetadataExpired, events[0].Kind)
	assert.ErrorIs(t, events[0].Err, saml.ErrUnknownServiceProvider)
	assert.ErrorIs(t, events[0].Err, saml.ErrServiceProviderMetadataExpired)
}

func TestIDPExpiredMetadataIsTheCauseOfAnUnknownServiceProvider(t *testing.T) {
	testCases := []struct {
		name string
		have func(t *testing.T, test *IdentityProviderTest, entityID string) error
	}{
		{name: "AuthnRequest", have: func(t *testing.T, test *IdentityProviderTest, entityID string) error {
			_, err := interopValidate(test, "")

			return err
		}},
		{name: "IDPInitiated", have: func(t *testing.T, test *IdentityProviderTest, entityID string) error {
			var handled *saml.StatusError

			test.Config().HTTPErrorHandler = func(w http.ResponseWriter, _ *http.Request, err *saml.StatusError) {
				handled = err

				http.Error(w, "our own page", err.HTTPStatus())
			}

			w := httptest.NewRecorder()
			test.IDP.ServeIDPInitiated(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/services/sp/whoami", nil), IDPInitiatedRequest{ServiceProviderID: entityID})
			assert.Equal(t, http.StatusNotFound, w.Code)
			require.NotNil(t, handled)

			return handled
		}},
		{name: "LogoutRequest", have: func(t *testing.T, test *IdentityProviderTest, entityID string) error {
			test.Config().LogoutURL = mustParseURL(logoutTestSLOURL)

			el := unsignedTestLogoutRequest(t, test, logoutTestSLOURL)
			el.FindElement("./Issuer").SetText(entityID)

			req, err := NewLogoutRequest(&test.IDP, postLogoutBody(elementBytes(t, el)))
			require.NoError(t, err)

			return req.Validate()
		}},
		{name: "FrontChannel", have: func(t *testing.T, test *IdentityProviderTest, entityID string) error {
			_, _, err := test.IDP.verifyFrontChannelRequester(httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/nameid", nil), etree.NewElement("Request"), samlcore.DetachedSignature{}, entityID)

			return err
		}},
		{name: "SOAP", have: func(t *testing.T, test *IdentityProviderTest, entityID string) error {
			_, _, err := test.IDP.verifySOAPRequester(httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/soap", nil), etree.NewElement("Request"), entityID)

			return err
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			test.Store().ServiceProviderProvider = expiredMetadataProvider(test)

			err := tc.have(t, test, spConfig(&test.SP).MetadataURL.String())
			assert.ErrorIs(t, err, saml.ErrUnknownServiceProvider)
			assert.ErrorIs(t, err, saml.ErrServiceProviderMetadataExpired)

			test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
				GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return nil, os.ErrNotExist },
			}

			err = tc.have(t, test, spConfig(&test.SP).MetadataURL.String())
			assert.ErrorIs(t, err, saml.ErrUnknownServiceProvider)
			assert.NotErrorIs(t, err, saml.ErrServiceProviderMetadataExpired)
		})
	}
}

func TestIDPNameIDMappingTargetWithExpiredMetadata(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	test.Store().ServiceProviderProvider = expiredMetadataProvider(test)

	target := spConfig(&test.SP).MetadataURL.String()
	req := &NameIDMappingRequest{
		IDP:                     &test.IDP,
		HTTPRequest:             httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/nameid-mapping", nil),
		Request:                 saml.NameIDMappingRequest{NameIDPolicy: &saml.NameIDPolicy{SPNameQualifier: &target}},
		serviceProviderMetadata: &saml.EntityDescriptor{EntityID: "https://other.example.com"},
	}

	_, err := test.IDP.nameIDMappingTarget(req.HTTPRequest, req)
	assert.ErrorIs(t, err, saml.ErrInvalidNameIDPolicy)
	assert.ErrorIs(t, err, saml.ErrServiceProviderMetadataExpired)
}

func expiredMetadataProvider(test *IdentityProviderTest) *mockServiceProviderProvider {
	return &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
			metadata := test.SP.Metadata(context.Background())
			if serviceProviderID != metadata.EntityID {
				return nil, os.ErrNotExist
			}

			metadata.ValidUntil = saml.RelaxedTime{Time: testNow().Add(-time.Hour)}

			return metadata, nil
		},
	}
}
