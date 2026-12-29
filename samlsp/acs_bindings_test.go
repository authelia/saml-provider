// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

// SAML2Int SDP-MD04.
func TestServiceProviderAssertionConsumerBindings(t *testing.T) {
	const refused = "which is not one of samlsp.Config.AssertionConsumerBindings"

	forms := map[string]url.Values{
		saml.HTTPPostBinding:           {"SAMLResponse": {"!"}},
		saml.HTTPPostSimpleSignBinding: {"SAMLResponse": {"!"}, "Signature": {"!"}, "SigAlg": {"!"}},
	}

	testCases := []struct {
		name     string
		have     []string
		expected map[string]int
	}{
		{name: "Default", expected: map[string]int{saml.HTTPPostBinding: 1, saml.HTTPArtifactBinding: 2, saml.HTTPPostSimpleSignBinding: 3}},
		{name: "Post", have: []string{saml.HTTPPostBinding}, expected: map[string]int{saml.HTTPPostBinding: 1}},
		{name: "Artifact", have: []string{saml.HTTPArtifactBinding}, expected: map[string]int{saml.HTTPArtifactBinding: 2}},
		{name: "SimpleSignAndPost", have: []string{saml.HTTPPostSimpleSignBinding, saml.HTTPPostBinding}, expected: map[string]int{saml.HTTPPostBinding: 1, saml.HTTPPostSimpleSignBinding: 3}},
		{name: "Unknown", have: []string{saml.PAOSBinding}, expected: map[string]int{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sp, transport := artifactSP(t)
			spConfig(sp).AssertionConsumerBindings = tc.have
			store := newRecordingReplayStore()
			spStore(sp).ReplayStore = store

			actual := map[string]int{}

			for _, endpoint := range sp.Metadata(t.Context()).SPSSODescriptors[0].AssertionConsumerServices {
				assert.Equal(t, spConfig(sp).AcsURL.String(), endpoint.Location)
				actual[endpoint.Binding] = endpoint.Index
			}

			assert.Equal(t, tc.expected, actual)

			for _, binding := range assertionConsumerBindings {
				var err error

				if binding == saml.HTTPArtifactBinding {
					_, err = resolveArtifact(t, sp, artifactFor(spStore(sp).IDPMetadata, 0, 1))
				} else {
					r := httptest.NewRequest(http.MethodPost, spConfig(sp).AcsURL.String(), strings.NewReader(forms[binding].Encode()))
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					require.NoError(t, r.ParseForm())

					_, err = sp.ParseResponse(r, nil)
				}

				_, requestErr := sp.MakeAuthenticationRequest(t.Context(), "", saml.HTTPPostBinding, binding)

				if _, ok := tc.expected[binding]; ok {
					assert.NotContains(t, privateError(err).Error(), refused)
					assert.NoError(t, requestErr)

					continue
				}

				require.ErrorContains(t, privateError(err), refused)
				require.ErrorIs(t, err, saml.ErrInvalidResponse)
				assert.ErrorContains(t, requestErr, "AssertionConsumerBindings")
			}

			if _, ok := tc.expected[saml.HTTPArtifactBinding]; !ok {
				assert.Empty(t, transport.requests)
				assert.Equal(t, 0, store.calls())
			}
		})
	}
}

// A form without the SimpleSign fields may be on either binding, as both allow XML signatures (SimpleSign §2.4).
func TestServiceProviderAssertionConsumerBindingsWithoutASimpleSignature(t *testing.T) {
	testCases := []struct {
		name     string
		have     []string
		expected bool
	}{
		{name: "Default", expected: true},
		{name: "Post", have: []string{saml.HTTPPostBinding}, expected: true},
		{name: "SimpleSign", have: []string{saml.HTTPPostSimpleSignBinding}, expected: true},
		{name: "Artifact", have: []string{saml.HTTPArtifactBinding}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			spStore(&test.SP).IDPMetadata = test.IDP.Metadata(t.Context())
			test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
				GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) {
					return test.SP.Metadata(t.Context()), nil
				},
			}
			test.Config().SessionProvider = &mockSessionProvider{GetSessionFunc: func(http.ResponseWriter, *http.Request, *samlidp.AuthnRequest) *saml.Session {
				return &saml.Session{ID: "session", NameID: "alice", UserName: "alice"}
			}}

			request, err := test.SP.MakeAuthenticationRequest(t.Context(), test.SP.GetSSOBindingLocation(t.Context(), saml.HTTPPostSimpleSignBinding), saml.HTTPPostSimpleSignBinding, saml.HTTPPostBinding)
			require.NoError(t, err)
			form, err := test.SP.PostSimpleSignForm(t.Context(), request, "", "")
			require.NoError(t, err)

			w := httptest.NewRecorder()
			test.IDP.ServeSSO(w, postForm(signatureTestSSOURL, formValues(string(form))))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			response := formValues(w.Body.String())
			require.False(t, response.Has("Signature"))
			require.False(t, response.Has("SigAlg"))

			spConfig(&test.SP).AssertionConsumerBindings = tc.have

			r := postForm(spConfig(&test.SP).AcsURL.String(), response)
			require.NoError(t, r.ParseForm())

			_, err = test.SP.ParseResponse(r, []string{request.ID})
			if !tc.expected {
				require.ErrorContains(t, privateError(err), "which is not one of samlsp.Config.AssertionConsumerBindings")

				return
			}

			require.NoError(t, privateError(err))
		})
	}
}

func TestCheckAssertionConsumerBindings(t *testing.T) {
	testCases := []struct {
		name     string
		have     []string
		expected string
	}{
		{name: "None"},
		{name: "All", have: assertionConsumerBindings},
		{name: "Unsupported", have: []string{saml.HTTPPostBinding, saml.HTTPRedirectBinding}, expected: saml.HTTPRedirectBinding},
		{name: "Empty", have: []string{""}, expected: `""`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := (&Provider{Store: &Store{}, Config: &Config{AssertionConsumerBindings: tc.have}}).CheckAssertionConsumerBindings(t.Context())
			if tc.expected != "" {
				require.ErrorContains(t, err, tc.expected)

				return
			}

			require.NoError(t, err)
		})
	}
}
