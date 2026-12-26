// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSPReportsPartialLogout(t *testing.T) {
	testCases := []struct {
		name     string
		have     Status
		ids      []string
		expected error
	}{
		{name: "ShouldAcceptSuccess", have: Status{StatusCode: StatusCode{Value: StatusSuccess}}, ids: []string{"id-request"}},
		// SAMLCore §3.7.3.2.
		{name: "ShouldReportPartialLogout", have: withPartialLogout(Status{StatusCode: StatusCode{Value: StatusSuccess}}), ids: []string{"id-request"}, expected: ErrPartialLogout},
		{name: "ShouldRefusePartialLogoutOfOtherRequest", have: withPartialLogout(Status{StatusCode: StatusCode{Value: StatusSuccess}}), ids: []string{"id-other"}, expected: ErrInResponseToMismatch},
		{name: "ShouldRefuseFailure", have: Status{StatusCode: StatusCode{Value: StatusResponder, StatusCode: &StatusCode{Value: StatusPartialLogout}}}, ids: []string{"id-request"}, expected: ErrReceivedStatus},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)
			idp := &ServiceProvider{Store: &ServiceProviderStore{IDPMetadata: spStore(&f.sp).IDPMetadata}, Config: &ServiceProviderConfig{EntityID: spStore(&f.sp).IDPMetadata.EntityID, Key: f.key, Certificate: f.cert, Clock: spConfig(&f.sp).Clock}}

			response, err := idp.MakeLogoutResponse(context.Background(), spConfig(&f.sp).SloURL.String(), "id-request")
			require.NoError(t, err)

			response.Status = tc.have
			require.NoError(t, idp.SignLogoutResponse(context.Background(), response))

			location, err := idp.RedirectURL(context.Background(), response, "")
			require.NoError(t, err)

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
