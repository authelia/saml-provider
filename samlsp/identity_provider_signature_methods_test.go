// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/samlidp"
)

func TestRefusedSignatureMethodIsAnsweredAsAnInvalidSignature(t *testing.T) {
	t.Run("ServeSSO", func(t *testing.T) {
		test := signatureTestIDP(t)
		spConfig(&test.SP).SignatureMethod = dsig.RSASHA1SignatureMethod
		spConfig(&test.SP).SendUnsignedAuthnRequests = false

		w := httptest.NewRecorder()
		test.IDP.ServeSSO(w, httptest.NewRequest(http.MethodGet, signedRedirectURL(t, test).String(), nil))
		assert.Equal(t, w.Code, http.StatusBadRequest)
	})

	t.Run("ServeSLO", func(t *testing.T) {
		test, provider := logoutTestIDP(t)
		spConfig(&test.SP).SignatureMethod = dsig.RSASHA1SignatureMethod
		spConfig(&test.SP).SendUnsignedAuthnRequests = false

		for _, request := range []func(*testing.T, *Provider, func(*saml.LogoutRequest)) (*http.Request, string){redirectLogoutRequest, postLogoutRequest} {
			r, _ := request(t, &test.SP, nil)
			w := serveSLO(test, r)
			assert.Equal(t, w.Code, http.StatusBadRequest)
			assert.Len(t, provider.terminated, 0)
		}
	})

	t.Run("ServeSOAPLogout", func(t *testing.T) {
		test, provider := soapLogoutTestIDP(t)
		spConfig(&test.SP).SignatureMethod = dsig.RSASHA1SignatureMethod
		spConfig(&test.SP).SendUnsignedAuthnRequests = false

		r, _ := soapLogoutRequest(t, &test.SP, nil)
		response := soapLogoutResponse(t, serveSOAPLogout(test, r))
		assert.Equal(t, response.Status.StatusCode.Value, saml.StatusRequester)
		require.NotNil(t, response.Status.StatusCode.StatusCode)
		assert.Equal(t, response.Status.StatusCode.StatusCode.Value, saml.StatusRequestDenied)
		assert.Len(t, provider.terminated, 0)
	})
}

func TestServiceProviderSignaturePolicyDefaults(t *testing.T) {
	policy, err := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).signaturePolicy(context.Background())
	require.NoError(t, err)
	assert.Equal(t, sigverify.DefaultSignatureMethods, policy.SignatureMethods)
	assert.Equal(t, sigverify.DefaultDigestMethods, policy.DigestMethods)
	assert.False(t, slices.Contains(policy.SignatureMethods, dsig.RSASHA1SignatureMethod))
	assert.False(t, slices.Contains(policy.DigestMethods, dsig.SHA1DigestMethod))
	assert.False(t, policy.RequireExclusiveCanonicalization)

	policy, err = (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, RequireExclusiveCanonicalization: true}}).signaturePolicy(context.Background())
	require.NoError(t, err)
	assert.True(t, policy.RequireExclusiveCanonicalization)

	for _, method := range []string{dsig.RSASHA1SignatureMethod, dsig.ECDSASHA1SignatureMethod, dsig.RSASHA256SignatureMethod} {
		assert.True(t, slices.Contains(anySignaturePolicy.SignatureMethods, method))
	}

	assert.Nil(t, anySignaturePolicy.DigestMethods)
}

func elementBytes(t *testing.T, el *etree.Element) []byte {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el)
	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	return buf
}

type serviceProviderSignatureConfig struct {
	*samlidp.Config
	entityID string
}

func (c *serviceProviderSignatureConfig) GetSignatureMethods(ctx context.Context) []string {
	if sp := samlidp.ServiceProviderFromContext(ctx); sp != nil && sp.EntityID == c.entityID {
		return []string{dsig.RSASHA256SignatureMethod, dsig.RSASHA1SignatureMethod}
	}

	return c.Config.GetSignatureMethods(ctx)
}

func (c *serviceProviderSignatureConfig) GetDigestMethods(ctx context.Context) []string {
	if sp := samlidp.ServiceProviderFromContext(ctx); sp != nil && sp.EntityID == c.entityID {
		return []string{dsig.SHA256DigestMethod, dsig.SHA1DigestMethod}
	}

	return c.Config.GetDigestMethods(ctx)
}
