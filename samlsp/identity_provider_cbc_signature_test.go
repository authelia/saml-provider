// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"
	"authelia.com/provider/saml/xmlenc"
)

func TestResponseWithCBCAssertionIsSigned(t *testing.T) {
	testCases := []struct {
		name     string
		have     xmlenc.BlockCipher
		sign     saml.ResponseSigning
		allow    bool
		expected bool
	}{
		// SAMLProf §4.1.3.5 (errata E93).
		{name: "ShouldSignResponseWithCBC", have: xmlenc.AES256CBC, sign: saml.SignAssertion, expected: true},
		{name: "ShouldNotSignResponseWithGCM", have: xmlenc.AES256GCM, sign: saml.SignAssertion},
		{name: "ShouldNotSignResponseWithCBCWhenAllowed", have: xmlenc.AES256CBC, sign: saml.SignAssertion, allow: true},
		{name: "ShouldStillSignBothWithCBCWhenAllowed", have: xmlenc.AES256CBC, allow: true, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			test.Config().ContentEncryptionMethods = []string{tc.have.Algorithm()}
			issuanceFor(test, samlidp.ServiceProviderIssuance{Sign: tc.sign, AllowUnsignedCBC: tc.allow})

			responseEl, responseXML, id := issuanceSSO(t, test)

			response, assertion, encrypted := issuanceSignatures(t, &test.SP, responseEl)
			require.True(t, encrypted)
			assert.NotNil(t, assertion)
			assert.Equal(t, tc.expected, response != nil)

			_, err := test.SP.ParseXMLResponse(context.Background(), responseXML, []string{id}, spConfig(&test.SP).AcsURL)
			if tc.allow && !tc.expected {
				assert.ErrorContains(t, privateError(err), "is not encrypted with a block cipher in GCM mode")

				return
			}

			assert.NoError(t, err)
		})
	}
}
