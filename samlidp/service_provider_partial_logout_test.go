// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func TestSPReportsPartialLogout(t *testing.T) {
	testCases := []struct {
		name     string
		have     saml.Status
		ids      []string
		expected error
	}{
		{name: "ShouldAcceptSuccess", have: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}, ids: []string{"id-request"}},
		// SAMLCore §3.7.3.2.
		{name: "ShouldReportPartialLogout", have: withPartialLogout(saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}), ids: []string{"id-request"}, expected: saml.ErrPartialLogout},
		{name: "ShouldRefusePartialLogoutOfOtherRequest", have: withPartialLogout(saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}), ids: []string{"id-other"}, expected: saml.ErrInResponseToMismatch},
		{name: "ShouldRefuseFailure", have: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusResponder, StatusCode: &saml.StatusCode{Value: saml.StatusPartialLogout}}}, ids: []string{"id-request"}, expected: saml.ErrReceivedStatus},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)
			idp := &samlsp.Provider{Store: &samlsp.Store{IDPMetadata: spStore(&f.sp).IDPMetadata}, Config: &samlsp.Config{EntityID: spStore(&f.sp).IDPMetadata.EntityID, Key: f.key, Certificate: f.cert, Clock: spConfig(&f.sp).Clock}}

			response, err := idp.MakeLogoutResponse(context.Background(), spConfig(&f.sp).SloURL.String(), "id-request")
			require.NoError(t, err)

			response.Status = tc.have
			require.NoError(t, idp.SignLogoutResponse(context.Background(), response))

			location, err := idp.RedirectURL(context.Background(), response, "")
			require.NoError(t, err)

			spStore(&f.sp).ReplayStore = forgetfulReplayStore{}

			for _, err := range []error{
				f.sp.ValidateLogoutResponseForm(context.Background(), base64.StdEncoding.EncodeToString(elementBytes(t, response.Element())), tc.ids),
				f.sp.ValidateLogoutResponseRedirect(context.Background(), location, tc.ids),
			} {
				if tc.expected == nil {
					assert.NoError(t, err)
				} else {
					assert.ErrorIs(t, err, tc.expected)
				}
			}
		})
	}
}
