// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"encoding/base64"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestServiceProviderLogoutResponseReplay(t *testing.T) {
	success := saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}
	partial := saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess, StatusCode: &saml.StatusCode{Value: saml.StatusPartialLogout}}}
	failed := saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusResponder}}

	testCases := []struct {
		name         string
		have         saml.Status
		haveUnsigned bool
		expected     error
		expectedNext error
	}{
		{name: "Success", have: success, expectedNext: saml.ErrReplayed},
		{name: "Partial", have: partial, expected: saml.ErrPartialLogout, expectedNext: saml.ErrReplayed},
		{name: "Failed", have: failed, expected: saml.ErrReceivedStatus, expectedNext: saml.ErrReplayed},
		{name: "Unsigned", have: success, haveUnsigned: true},
	}

	for _, tc := range testCases {
		for _, binding := range []string{saml.HTTPPostBinding, saml.HTTPRedirectBinding} {
			t.Run(tc.name+"/"+binding, func(t *testing.T) {
				f := newLogoutResponseFixture(t)
				spConfig(&f.sp).AllowUnsignedLogoutResponse = tc.haveUnsigned
				store := newTestReplayStore(4)
				spStore(&f.sp).ReplayStore = store

				idp := &Provider{Store: &Store{IDPMetadata: spStore(&f.sp).IDPMetadata}, Config: &Config{EntityID: spStore(&f.sp).IDPMetadata.EntityID, Clock: testClock{}}}
				if !tc.haveUnsigned {
					spConfig(idp).Key, spConfig(idp).Certificate = f.key, f.cert
				}

				response := idp.newLogoutResponse(t.Context(), spConfig(&f.sp).SloURL.String(), "id-request", tc.have)

				var message []byte

				validate := func(ids ...string) error {
					return f.sp.ValidateLogoutResponseForm(t.Context(), base64.StdEncoding.EncodeToString(message), ids)
				}

				if binding == saml.HTTPRedirectBinding {
					location, err := idp.RedirectURL(t.Context(), response, "")
					require.NoError(t, err)

					validate = func(ids ...string) error { return f.sp.ValidateLogoutResponseRedirect(t.Context(), location, ids) }
				} else {
					if !tc.haveUnsigned {
						require.NoError(t, idp.SignLogoutResponse(t.Context(), response))
					}

					var err error

					message, err = samlcore.ElementToBytes(response.Element())
					require.NoError(t, err)
				}

				require.ErrorIs(t, validate("id-other"), saml.ErrInResponseToMismatch)
				assert.Zero(t, store.Len())

				require.ErrorIs(t, validate("id-request"), tc.expected)
				assert.ErrorIs(t, validate("id-request"), tc.expectedNext)
			})
		}
	}
}

func TestServiceProviderLogoutResponseWithoutAnID(t *testing.T) {
	f := newLogoutResponseFixture(t)
	idp := &Provider{Store: &Store{}, Config: &Config{EntityID: spStore(&f.sp).IDPMetadata.EntityID, Clock: testClock{}, Key: f.key, Certificate: f.cert}}
	response := idp.newLogoutResponse(t.Context(), spConfig(&f.sp).SloURL.String(), "id-request", saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}})
	response.ID = ""

	location, err := idp.RedirectURL(t.Context(), response, "")
	require.NoError(t, err)
	assert.ErrorIs(t, f.sp.ValidateLogoutResponseRedirect(t.Context(), location, []string{"id-request"}), saml.ErrInvalidResponse)
}

func TestServiceProviderLogoutResponseReplayStore(t *testing.T) {
	f := newLogoutResponseFixture(t)
	spStore(&f.sp).ReplayStore = saml.NewMemoryReplayStore(1)
	require.NoError(t, spStore(&f.sp).ReplayStore.Consume(t.Context(), "other", time.Now().Add(time.Hour)))

	assert.ErrorIs(t, f.sp.ValidateLogoutResponseRedirect(t.Context(), &url.URL{RawQuery: f.signed(t, "")}, []string{"id-request"}), saml.ErrReplayStoreFull)
}
