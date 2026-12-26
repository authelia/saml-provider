// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/xml"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestServeSLOAcceptsRequestSignedWithKeyValueKey(t *testing.T) {
	key, _ := spCertTestKeys(t)

	setup := func(t *testing.T) (*IdentityProviderTest, *logoutSessionProvider) {
		t.Helper()

		test, provider := logoutTestIDP(t)
		spConfig(&test.SP).Key = key

		useServiceProviderMetadata(test, signingKeyValueMetadata(t, &test.SP, saml.KeyInfo{KeyValues: []saml.KeyValue{saml.NewRSAKeyValue(&key.PublicKey)}}))

		return test, provider
	}

	t.Run("redirect", func(t *testing.T) {
		test, provider := setup(t)
		r, id := redirectLogoutRequest(t, &test.SP, nil)

		_, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, id, response.InResponseTo)
		assert.Equal(t, saml.StatusSuccess, response.Status.StatusCode.Value)
		assert.Len(t, provider.terminated, 1)
	})

	t.Run("post", func(t *testing.T) {
		test, provider := setup(t)
		r, id := postLogoutRequest(t, &test.SP, nil)

		_, _, response := postedLogoutResponse(t, serveSLO(test, r))
		assert.Equal(t, id, response.InResponseTo)
		assert.Equal(t, saml.StatusSuccess, response.Status.StatusCode.Value)
		assert.Len(t, provider.terminated, 1)
	})

	t.Run("another key", func(t *testing.T) {
		test, provider := setup(t)
		spConfig(&test.SP).Key = test.SPKey

		for _, r := range []*http.Request{
			first(redirectLogoutRequest(t, &test.SP, nil)),
			first(postLogoutRequest(t, &test.SP, nil)),
		} {
			assert.Equal(t, http.StatusBadRequest, serveSLO(test, r).Code)
		}

		assert.Empty(t, provider.lookups)
		assert.Empty(t, provider.terminated)
	})
}

func signingKeyValueMetadata(t *testing.T, sp *Provider, keyInfo saml.KeyInfo) *saml.EntityDescriptor {
	t.Helper()

	metadata := sp.Metadata(context.Background())
	replaced := 0

	for i := range metadata.SPSSODescriptors {
		keyDescriptors := metadata.SPSSODescriptors[i].KeyDescriptors

		for j := range keyDescriptors {
			if keyDescriptors[j].Use != "signing" {
				continue
			}

			keyDescriptors[j].KeyInfo = keyInfo
			replaced++
		}
	}

	require.NotZero(t, replaced, "the service provider has no signing key")

	buf, err := xml.Marshal(metadata)
	require.NoError(t, err)

	parsed := &saml.EntityDescriptor{}

	require.NoError(t, xml.Unmarshal(buf, parsed))

	return parsed
}

func useServiceProviderMetadata(test *IdentityProviderTest, metadata *saml.EntityDescriptor) {
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) { return metadata, nil },
	}
}

func first(r *http.Request, _ string) *http.Request {
	return r
}
