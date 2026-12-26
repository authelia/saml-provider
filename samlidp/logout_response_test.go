// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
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
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/samlsp"
)

func TestLogoutResponseValid(t *testing.T) {
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
		t.Run(binding, func(t *testing.T) {
			test, _ := logoutTestIDP(t)
			state := logoutResponseState(test)

			resp, err := validateLogoutResponse(test, signedLogoutResponse(t, binding, &test.SP, &test.SP, nil), state)
			require.NoError(t, err)
			assert.Equal(t, resp.RelayState, "state-id")

			resp.outcome(&state.Participants[0])
			assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeSuccess)
			assert.Equal(t, outstandingRequestID(state), "")
		})
	}
}

func TestLogoutResponseRejects(t *testing.T) {
	cases := []struct {
		name         string
		mutate       func(*saml.LogoutResponse)
		state        func(*LogoutState)
		signer       func(*testing.T, *IdentityProviderTest) *samlsp.Provider
		expected     string
		uncorrelated bool
	}{
		{name: "unsigned", signer: func(*testing.T, *IdentityProviderTest) *samlsp.Provider { return nil }, expected: "response is not signed"},
		{name: "signed by another key", signer: func(t *testing.T, test *IdentityProviderTest) *samlsp.Provider {
			other := serviceProviderWithOtherKey(t, test)

			return &other
		}, expected: "invalid response signature"},
		{name: "wrong InResponseTo", mutate: func(r *saml.LogoutResponse) { r.InResponseTo = "id-other" }, expected: "response is not to the outstanding logout request", uncorrelated: true},
		{name: "no InResponseTo", mutate: func(r *saml.LogoutResponse) { r.InResponseTo = "" }, expected: "response is not to the outstanding logout request", uncorrelated: true},
		{name: "wrong issuer", mutate: func(r *saml.LogoutResponse) { r.Issuer.Value = "https://other.example.com/metadata" }, expected: "response is not from the service provider that was sent the logout request", uncorrelated: true},
		{name: "no issuer", mutate: func(r *saml.LogoutResponse) { r.Issuer = nil }, expected: "response is not from the service provider that was sent the logout request", uncorrelated: true},
		{name: "issuer of another format", mutate: func(r *saml.LogoutResponse) { r.Issuer.Format = string(saml.UnspecifiedNameIDFormat) }, expected: "an issuer which is not of the entity format"},
		{name: "unrelated with an issuer of another format", mutate: func(r *saml.LogoutResponse) {
			r.InResponseTo, r.Issuer.Format = "id-other", string(saml.UnspecifiedNameIDFormat)
		}, expected: "response is not to the outstanding logout request", uncorrelated: true},
		{name: "unrelated with version 1.0", mutate: func(r *saml.LogoutResponse) { r.InResponseTo, r.Version = "id-other", "1.0" }, expected: "response is not to the outstanding logout request", uncorrelated: true},
		{name: "wrong destination", mutate: func(r *saml.LogoutResponse) { r.Destination = "https://idp.example.com/other" }, expected: `not "https://idp.example.com/other"`},
		{name: "expired", mutate: func(r *saml.LogoutResponse) {
			r.IssueInstant = saml.RelaxedTime{Time: r.IssueInstant.Add(-saml.DefaultMaxIssueDelay - timeutil.DefaultMaxClockSkew)}
		}, expected: "response expired at"},
		{name: "in the future", mutate: func(r *saml.LogoutResponse) {
			r.IssueInstant = saml.RelaxedTime{Time: r.IssueInstant.Add(timeutil.DefaultMaxClockSkew + time.Minute)}
		}, expected: "response issued in the future"},
		{name: "version 1.0", mutate: func(r *saml.LogoutResponse) { r.Version = "1.0" }, expected: "expected SAML response version 2.0 got 1.0"},
		{name: "no outstanding request", state: func(s *LogoutState) { s.clearRequests() }, expected: "there is no outstanding logout request", uncorrelated: true},
	}

	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
		for _, tc := range cases {
			t.Run(binding+"/"+tc.name, func(t *testing.T) {
				test, _ := logoutTestIDP(t)
				state := logoutResponseState(test)

				if tc.state != nil {
					tc.state(state)
				}

				signer := &test.SP
				if tc.signer != nil {
					signer = tc.signer(t, test)
				}

				_, err := validateLogoutResponse(test, signedLogoutResponse(t, binding, &test.SP, signer, tc.mutate), state)
				require.ErrorContains(t, err, tc.expected)
				assert.Equal(t, errors.Is(err, saml.ErrLogoutResponseUncorrelated), tc.uncorrelated, "error: %v", err)
			})
		}
	}

	t.Run("oversized body", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 2*samlcore.MaxAuthnRequestBodySize)))}}
		r := httptest.NewRequest(http.MethodPost, logoutTestSLOURL, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		_, err := validateLogoutResponse(test, r, logoutResponseState(test))
		require.ErrorContains(t, err, "request body too large")
	})

	t.Run("unknown service provider", func(t *testing.T) {
		test, _ := logoutTestIDP(t)
		state := logoutResponseState(test)
		state.Participants[0].ServiceProviderEntityID = "https://unknown.example.com/metadata"

		_, err := validateLogoutResponse(test, signedLogoutResponse(t, saml.HTTPPostBinding, &test.SP, &test.SP, func(r *saml.LogoutResponse) {
			r.Issuer.Value = "https://unknown.example.com/metadata"
		}), state)
		require.ErrorContains(t, err, "cannot find service provider https://unknown.example.com/metadata")
	})
}

func TestLogoutResponseNonSuccessStatus(t *testing.T) {
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
		t.Run(binding, func(t *testing.T) {
			test, _ := logoutTestIDP(t)
			state := logoutResponseState(test)

			r := signedLogoutResponse(t, binding, &test.SP, &test.SP, func(r *saml.LogoutResponse) {
				r.Status.StatusCode.Value = saml.StatusRequester
			})

			resp, err := validateLogoutResponse(test, r, state)
			require.NoError(t, err)

			resp.outcome(&state.Participants[0])
			assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeFailed)
			assert.Equal(t, state.Participants[0].Reason, saml.StatusRequester)
		})
	}
}

func TestLogoutResponseOutcomeWithoutStatusIsFailed(t *testing.T) {
	test, _ := logoutTestIDP(t)
	state := logoutResponseState(test)
	resp := &LogoutResponse{}

	resp.outcome(&state.Participants[0])
	assert.Equal(t, state.Participants[0].Outcome, saml.LogoutOutcomeFailed)
}

func TestLogoutResponseOutcome(t *testing.T) {
	testCases := []struct {
		name     string
		code     saml.StatusCode
		outcome  saml.LogoutOutcome
		expected string
	}{
		{"Success", saml.StatusCode{Value: saml.StatusSuccess}, saml.LogoutOutcomeSuccess, ""},
		{"SuccessPartialLogout", saml.StatusCode{Value: saml.StatusSuccess, StatusCode: &saml.StatusCode{Value: saml.StatusPartialLogout}}, saml.LogoutOutcomeFailed, saml.StatusPartialLogout},
		{"SuccessOtherSecondLevel", saml.StatusCode{Value: saml.StatusSuccess, StatusCode: &saml.StatusCode{Value: saml.StatusRequestDenied}}, saml.LogoutOutcomeSuccess, ""},
		{"Responder", saml.StatusCode{Value: saml.StatusResponder}, saml.LogoutOutcomeFailed, saml.StatusResponder},
		{"ResponderPartialLogout", saml.StatusCode{Value: saml.StatusResponder, StatusCode: &saml.StatusCode{Value: saml.StatusPartialLogout}}, saml.LogoutOutcomeFailed, saml.StatusResponder},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, _ := logoutTestIDP(t)
			state := logoutResponseState(test)
			resp := &LogoutResponse{Response: saml.LogoutResponse{Status: saml.Status{StatusCode: tc.code}}}

			resp.outcome(&state.Participants[0])
			assert.Equal(t, state.Participants[0].Outcome, tc.outcome)
			assert.Equal(t, state.Participants[0].Reason, tc.expected)
		})
	}
}

func logoutResponseState(test *IdentityProviderTest) *LogoutState {
	state := propagationState(spConfig(&test.SP).MetadataURL.String())
	state.Participants[0].RequestID = logoutResponseTestRequestID

	return state
}

func signedLogoutResponse(t *testing.T, binding string, sp, signer *samlsp.Provider, mutate func(*saml.LogoutResponse)) *http.Request {
	t.Helper()

	unsigned := *cloneSP(sp)
	spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil
	response, err := unsigned.MakeLogoutResponse(context.Background(), logoutTestSLOURL, logoutResponseTestRequestID)
	require.NoError(t, err)

	if mutate != nil {
		mutate(response)
	}

	if binding == saml.HTTPRedirectBinding {
		sender := signer
		if sender == nil {
			sender = &unsigned
		}

		u, err := sender.RedirectURL(context.Background(), response, "state-id")
		require.NoError(t, err)

		return httptest.NewRequest(http.MethodGet, u.String(), nil)
	}

	if signer != nil {
		require.NoError(t, signer.SignLogoutResponse(context.Background(), response))
	}

	doc := etree.NewDocument()
	doc.SetRoot(response.Element())
	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(body)}, "RelayState": {"state-id"}}
	r := httptest.NewRequest(http.MethodPost, logoutTestSLOURL, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return r
}

func validateLogoutResponse(test *IdentityProviderTest, r *http.Request, state *LogoutState) (*LogoutResponse, error) {
	resp, err := NewLogoutResponse(&test.IDP, r)
	if err != nil {
		return nil, err
	}

	return resp, resp.Validate(state)
}
