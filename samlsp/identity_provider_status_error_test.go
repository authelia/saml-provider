// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
)

func TestServeSSODispositionFollowsTheRequestStage(t *testing.T) {
	testCases := []struct {
		name                string
		haveModify          func(test *IdentityProviderTest, request *saml.AuthnRequest)
		expectedErr         *saml.StatusError
		expectedRespondable bool
		expectedHTTPStatus  int

		expectedSilent bool
	}{
		{
			name:        "Malformed",
			haveModify:  func(_ *IdentityProviderTest, request *saml.AuthnRequest) { request.ID = "bad id " + hostileMarker },
			expectedErr: saml.ErrMalformedRequest, expectedHTTPStatus: http.StatusBadRequest, expectedSilent: true,
		},
		{
			name: "UnknownServiceProvider",
			haveModify: func(_ *IdentityProviderTest, request *saml.AuthnRequest) {
				request.Issuer.Value = "https://" + hostileMarker + ".example.com/\nforged"
			},
			expectedErr: saml.ErrUnknownServiceProvider, expectedHTTPStatus: http.StatusBadRequest,
		},
		{
			name: "ServiceProviderLookupFails",
			haveModify: func(test *IdentityProviderTest, _ *saml.AuthnRequest) {
				test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
					GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) {
						return nil, errors.New("database " + hostileMarker + " is down")
					},
				}
			},
			expectedErr: saml.ErrServerError, expectedHTTPStatus: http.StatusInternalServerError,
		},
		{
			name:        "SignatureRequired",
			haveModify:  func(test *IdentityProviderTest, _ *saml.AuthnRequest) { test.Config().WantAuthnRequestsSigned = true },
			expectedErr: saml.ErrSignatureRequired, expectedHTTPStatus: http.StatusBadRequest, expectedSilent: true,
		},
		{
			name: "NoEndpoint",
			haveModify: func(_ *IdentityProviderTest, request *saml.AuthnRequest) {
				request.AssertionConsumerServiceURL = "https://" + hostileMarker + ".example.com/acs"
			},
			expectedErr: saml.ErrNoResponseEndpoint, expectedHTTPStatus: http.StatusBadRequest, expectedSilent: true,
		},
		{
			name: "Destination",
			haveModify: func(_ *IdentityProviderTest, request *saml.AuthnRequest) {
				request.Destination = "https://" + hostileMarker + ".example.com/sso"
			},
			expectedErr: saml.ErrDestinationMismatch, expectedRespondable: true,
		},
		{
			name:        "Version",
			haveModify:  func(_ *IdentityProviderTest, request *saml.AuthnRequest) { request.Version = "3." + hostileMarker },
			expectedErr: saml.ErrVersionMismatch, expectedRespondable: true,
		},
		{
			name: "Binding",
			haveModify: func(_ *IdentityProviderTest, request *saml.AuthnRequest) {
				request.ProtocolBinding = "urn:" + hostileMarker
				request.AssertionConsumerServiceURL = ""
			},
			expectedErr: saml.ErrUnsupportedBinding, expectedRespondable: true,
		},
	}

	for _, tc := range testCases {
		for _, exposeDebug := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ExposeDebug=%v", tc.name, exposeDebug), func(t *testing.T) {
				test := NewIdentityProviderTest(t, applyKey)
				test.Config().ExposeDebug = exposeDebug

				request, err := test.SP.MakeAuthenticationRequest(context.Background(), "https://idp.example.com/saml/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
				require.NoError(t, err)

				tc.haveModify(test, request)

				w := serveSSO(test, postAuthnRequest(t, request))

				event := lastEvent(t, test)
				assert.Equal(t, event.Kind, saml.EventSSO)
				assert.Equal(t, event.Outcome, saml.OutcomeFailure)
				assert.True(t, errors.Is(event.Err, tc.expectedErr), "%+v", event.Err)
				assert.False(t, event.Verified)
				assert.Equal(t, strings.Contains(event.Err.Debug()+event.ServiceProvider, hostileMarker), !tc.expectedSilent)
				assert.False(t, strings.Contains(event.Err.Error(), hostileMarker))
				assert.False(t, strings.ContainsAny(event.String(), "\n\r"))

				if !tc.expectedRespondable {
					assert.Equal(t, w.Code, tc.expectedHTTPStatus)
					assert.Equal(t, w.Body.String(), http.StatusText(tc.expectedHTTPStatus)+"\n")

					return
				}

				require.Equal(t, w.Code, http.StatusOK, w.Body.String())

				doc, response := postedResponse(t, w.Body.String())

				top, second := statusCodes(response.Status)
				assert.Equal(t, top, tc.expectedErr.TopLevelField)
				assert.Equal(t, second, tc.expectedErr.SecondLevelField)
				assert.Equal(t, response.Status.StatusMessage.Value, tc.expectedErr.StatusMessageField)
				assert.Nil(t, response.Assertion)

				written, err := doc.WriteToString()
				require.NoError(t, err)

				if !exposeDebug {
					assert.Nil(t, response.Status.StatusDetail)
					assert.False(t, strings.Contains(written, hostileMarker), written)
					assert.False(t, strings.Contains(w.Body.String(), hostileMarker))

					return
				}

				assert.Contains(t, debugDetail(response.Status), hostileMarker)
				assert.Equal(t, strings.Count(written, hostileMarker), strings.Count(debugDetail(response.Status), hostileMarker))

				assert.NotNil(t, doc.Root().FindElement("./Signature"))
				assertSignedByIDP(t, test, doc.Root())
			})
		}
	}
}

func TestSessionProviderWritesStatusError(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)

	locked, err := saml.NewStatusError("account_locked", saml.StatusResponder, "https://idp.example.com/status/account-locked",
		"the account is locked", http.StatusForbidden)
	require.NoError(t, err)

	test.Config().SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(w http.ResponseWriter, _ *http.Request, req *samlidp.AuthnRequest) *saml.Session {
			assert.True(t, req.Respondable())
			assert.NoError(t, req.WriteErrorResponse(w, locked.
				WithStatusDetail(testStatusDetail("until tomorrow")).
				WithDebugf("the account of %s is locked", hostileMarker)))

			return nil
		},
	}

	w, id := serveSSOModified(t, test, func(*saml.AuthnRequest) {})
	require.Equal(t, w.Code, http.StatusOK, w.Body.String())

	doc, response := postedResponse(t, w.Body.String())
	assert.Equal(t, response.InResponseTo, id)

	top, second := statusCodes(response.Status)
	assert.Equal(t, top, saml.StatusResponder)
	assert.Equal(t, second, "https://idp.example.com/status/account-locked")
	assert.Equal(t, response.Status.StatusMessage.Value, "the account is locked")

	children := statusDetailChildren(response.Status)
	require.Len(t, children, 1)
	assert.Equal(t, children[0].Tag, "Reason")
	assert.Equal(t, children[0].NamespaceURI(), "https://example.com/ns/status")
	assert.Equal(t, children[0].Text(), "until tomorrow")
	assert.False(t, strings.Contains(w.Body.String(), hostileMarker))

	assertSignedByIDP(t, test, doc.Root())

	received := saml.StatusErrorFromStatus(response.Status)
	assert.True(t, errors.Is(received, saml.ErrReceivedStatus))
	assert.Equal(t, received.SecondLevelField, "https://idp.example.com/status/account-locked")
	assert.Contains(t, received.Debug(), "the account is locked")
	assert.Contains(t, received.Debug(), "until tomorrow")
	assert.Len(t, received.StatusDetailField, 0)
}

func TestServeSLOReportsAndEncodesErrors(t *testing.T) {
	t.Run("Success", func(t *testing.T) {
		test, _ := logoutTestIDP(t)

		r, id := redirectLogoutRequest(t, &test.SP, nil)
		w := serveSLO(test, r)
		assert.Equal(t, w.Code, http.StatusFound)

		event := lastEvent(t, test)
		assert.Equal(t, event.Kind, saml.EventLogout)
		assert.Equal(t, event.Outcome, saml.OutcomeSuccess)
		assert.True(t, event.Verified)
		assert.Equal(t, event.RequestID, id)
	})

	t.Run("NotRespondable", func(t *testing.T) {
		test, provider := logoutTestIDP(t)

		unsigned := *cloneSP(&test.SP)
		spConfig(&unsigned).SignatureMethod, spConfig(&unsigned).Key = "", nil

		r, _ := postLogoutRequest(t, &unsigned, nil)
		w := serveSLO(test, r)

		assert.Equal(t, w.Code, http.StatusBadRequest)
		assert.Equal(t, w.Body.String(), "Bad Request\n")
		assert.Len(t, provider.terminated, 0)

		event := lastEvent(t, test)
		assert.Equal(t, event.Outcome, saml.OutcomeFailure)
		assert.True(t, errors.Is(event.Err, saml.ErrSignatureRequired))
		assert.False(t, event.Verified)
	})

	for _, exposeDebug := range []bool{false, true} {
		t.Run(fmt.Sprintf("Respondable/ExposeDebug=%v", exposeDebug), func(t *testing.T) {
			test, provider := logoutTestIDP(t)
			test.Config().ExposeDebug = exposeDebug

			r, id := postLogoutRequest(t, &test.SP, func(request *saml.LogoutRequest) {
				request.Destination = "https://" + hostileMarker + ".example.com/slo"
			})

			_, _, response := postedLogoutResponse(t, serveSLO(test, r))

			assert.Equal(t, response.InResponseTo, id)
			assertLogoutStatus(t, &response, saml.StatusRequester, saml.StatusRequestDenied)
			assert.Equal(t, response.Status.StatusMessage.Value, saml.ErrDestinationMismatch.StatusMessageField)
			assert.Equal(t, strings.Contains(debugDetail(response.Status), hostileMarker), exposeDebug)
			assert.Len(t, provider.terminated, 0)

			event := lastEvent(t, test)
			assert.True(t, errors.Is(event.Err, saml.ErrDestinationMismatch))
			assert.True(t, event.Verified)
			assert.Contains(t, event.Err.Debug(), hostileMarker)
		})
	}

	t.Run("PartialLogout", func(t *testing.T) {
		test, provider := logoutTestIDP(t)
		provider.err = saml.ErrPartialLogout

		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		_, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assertLogoutStatus(t, &response, saml.StatusSuccess, saml.StatusPartialLogout)
		assert.Nil(t, response.Status.StatusMessage)

		event := lastEvent(t, test)
		assert.Equal(t, event.Kind, saml.EventLogout)
		assert.Equal(t, event.Outcome, saml.OutcomeWarning)
		assert.True(t, errors.Is(event.Err, saml.ErrPartialLogout))
	})

	t.Run("SessionNotEnded", func(t *testing.T) {
		test, provider := logoutTestIDP(t)
		provider.err = errors.New("the session store is down")

		r, _ := redirectLogoutRequest(t, &test.SP, nil)
		_, response := redirectedLogoutResponse(t, serveSLO(test, r))
		assertLogoutStatus(t, &response, saml.StatusResponder, "")

		events := test.Events.Events()
		require.Len(t, events, 2)
		assert.Equal(t, events[0].Kind, saml.EventSessionTermination)
		assert.Equal(t, events[0].Outcome, saml.OutcomeWarning)
		assert.Contains(t, events[0].Err.Debug(), "the session store is down")
		assert.Equal(t, events[1].Kind, saml.EventLogout)
		assert.Equal(t, events[1].Outcome, saml.OutcomeFailure)
	})
}

func lastEvent(t *testing.T, test *IdentityProviderTest) saml.Event {
	t.Helper()

	events := test.Events.Events()
	require.Len(t, events, 1, "%v", events)

	return events[0]
}

func debugDetail(status saml.Status) string {
	for _, child := range statusDetailChildren(status) {
		if child.Tag == "Debug" && child.NamespaceURI() == saml.StatusDetailDebugNamespace {
			return child.Text()
		}
	}

	return ""
}

func postAuthnRequest(t *testing.T, request *saml.AuthnRequest) *http.Request {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(request.Element())

	body, err := doc.WriteToBytes()
	require.NoError(t, err)

	return replayPostRequest(body, nil)
}

func assertSignedByIDP(t *testing.T, test *IdentityProviderTest, el *etree.Element) {
	t.Helper()

	spStore(&test.SP).IDPMetadata = test.IDP.Metadata(context.Background())
	assert.NoError(t, test.SP.validateSignature(context.Background(), el))
}
