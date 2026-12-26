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
	for name, tc := range map[string]struct {
		remoteAddr, sessionAddress, asserted string
	}{
		"ipv4":                        {remoteAddr: "192.0.2.1:1234", asserted: "192.0.2.1"},
		"ipv6":                        {remoteAddr: "[2001:db8::1]:1234", asserted: "2001:db8::1"},
		"ipv6 zone":                   {remoteAddr: "[fe80::1%eth0]:1234", asserted: "fe80::1"},
		"ShouldWriteMappedIPv4AsIPv4": {remoteAddr: "[::ffff:192.0.2.1]:1234", asserted: "192.0.2.1"},
		"no port":                     {remoteAddr: "192.0.2.1", asserted: "192.0.2.1"},
		"not an address":              {remoteAddr: "@", asserted: ""},
		"empty":                       {remoteAddr: "", asserted: ""},
		"from the session":            {remoteAddr: "198.51.100.7:1234", sessionAddress: "192.0.2.1", asserted: "192.0.2.1"},
		"invalid from session":        {remoteAddr: "198.51.100.7:1234", sessionAddress: "192.0.2.1:1234", asserted: ""},
	} {
		t.Run(name, func(t *testing.T) {
			confirmation, locality := assertedAddresses(t, tc.remoteAddr, &saml.Session{ID: "s", NameID: "alice", ClientAddress: tc.sessionAddress})
			assert.Equal(t, confirmation, tc.asserted)
			assert.Equal(t, locality, tc.asserted)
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
