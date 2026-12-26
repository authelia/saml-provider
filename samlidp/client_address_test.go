// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

func TestAssertionAddressIsClientIP(t *testing.T) {
	testCases := []struct {
		name                                       string
		expectedRemoteAddr, have, expectedAsserted string
	}{
		{name: "Ipv4", expectedRemoteAddr: "192.0.2.1:1234", expectedAsserted: "192.0.2.1"},
		{name: "Ipv6", expectedRemoteAddr: "[2001:db8::1]:1234", expectedAsserted: "2001:db8::1"},
		{name: "Ipv6Zone", expectedRemoteAddr: "[fe80::1%eth0]:1234", expectedAsserted: "fe80::1"},
		{name: "ShouldWriteMappedIPv4AsIPv4", expectedRemoteAddr: "[::ffff:192.0.2.1]:1234", expectedAsserted: "192.0.2.1"},
		{name: "NoPort", expectedRemoteAddr: "192.0.2.1", expectedAsserted: "192.0.2.1"},
		{name: "NotAnAddress", expectedRemoteAddr: "@", expectedAsserted: ""},
		{name: "Empty", expectedRemoteAddr: "", expectedAsserted: ""},
		{name: "FromTheSession", expectedRemoteAddr: "198.51.100.7:1234", have: "192.0.2.1", expectedAsserted: "192.0.2.1"},
		{name: "InvalidFromSession", expectedRemoteAddr: "198.51.100.7:1234", have: "192.0.2.1:1234", expectedAsserted: ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			confirmation, locality := assertedAddresses(t, tc.expectedRemoteAddr, &saml.Session{ID: "s", NameID: "alice", ClientAddress: tc.have})
			assert.Equal(t, confirmation, tc.expectedAsserted)
			assert.Equal(t, locality, tc.expectedAsserted)
		})
	}
}

func TestServeSSOMatchesConfirmationAddress(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	w := serveSSOWithSubject(t, test, subjectSession(), &saml.Subject{
		NameID: &saml.NameID{Value: "alice"},
		SubjectConfirmations: []saml.SubjectConfirmation{{
			Method:                  samlcore.BearerSubjectConfirmationMethod,
			SubjectConfirmationData: &saml.SubjectConfirmationData{Address: "192.0.2.1"},
		}},
	})
	assert.Equal(t, subjectResponse(t, w).Status.StatusCode.Value, saml.StatusSuccess)
}

func assertedAddresses(t *testing.T, remoteAddr string, session *saml.Session) (string, string) {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	req.HTTPRequest.RemoteAddr = remoteAddr
	require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, session))

	confirmations := req.Assertion.Subject.SubjectConfirmations
	require.Len(t, confirmations, 1)
	require.NotNil(t, confirmations[0].SubjectConfirmationData)
	require.Len(t, req.Assertion.AuthnStatements, 1)

	locality := req.Assertion.AuthnStatements[0].SubjectLocality
	if locality == nil {
		return confirmations[0].SubjectConfirmationData.Address, ""
	}

	require.NotEmpty(t, locality.Address, "a SubjectLocality without an address must be omitted")

	return confirmations[0].SubjectConfirmationData.Address, locality.Address
}
