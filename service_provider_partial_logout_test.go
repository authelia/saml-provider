// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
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
			idp := &ServiceProvider{EntityID: f.sp.IDPMetadata.EntityID, Key: f.key, Certificate: f.cert, IDPMetadata: f.sp.IDPMetadata, Clock: f.sp.Clock}

			response, err := idp.MakeLogoutResponse(f.sp.SloURL.String(), "id-request")
			require.NoError(t, err)

			response.Status = tc.have
			require.NoError(t, idp.SignLogoutResponse(response))

			location, err := response.Redirect("", idp)
			require.NoError(t, err)

			for _, err := range []error{
				f.sp.ValidateLogoutResponseForm(base64.StdEncoding.EncodeToString(elementBytes(t, response.Element())), tc.ids),
				f.sp.ValidateLogoutResponseRedirect(location, tc.ids),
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
