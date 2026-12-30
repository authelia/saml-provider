// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestSPRequiresTheIssuerOfAResponse(t *testing.T) {
	const missing = "the response has no Issuer"

	type delivery struct {
		signed    bool
		encrypted bool
		artifact  bool
		simple    bool
	}

	remove := func(response, issuer *etree.Element) { response.RemoveChild(issuer) }

	testCases := []struct {
		name     string
		have     func(response, issuer *etree.Element)
		delivery delivery
		allow    bool
		expected string
	}{
		{name: "Signed", delivery: delivery{signed: true}},
		{name: "Encrypted", delivery: delivery{encrypted: true}},
		{name: "MissingUnsigned", have: remove},
		{name: "MissingSigned", have: remove, delivery: delivery{signed: true}, expected: missing},
		{name: "MissingEncrypted", have: remove, delivery: delivery{encrypted: true}, expected: missing},
		{name: "MissingSignedAndEncrypted", have: remove, delivery: delivery{signed: true, encrypted: true}, expected: missing},
		{name: "MissingSignedByTheBinding", have: remove, delivery: delivery{simple: true}, expected: missing},
		{name: "MissingUnsignedOfAnArtifact", have: remove, delivery: delivery{artifact: true}},
		{name: "MissingSignedOfAnArtifact", have: remove, delivery: delivery{artifact: true, signed: true}, expected: missing},
		{name: "MissingEncryptedOfAnArtifact", have: remove, delivery: delivery{artifact: true, encrypted: true}, expected: missing},
		{name: "MissingSignedAllowed", have: remove, delivery: delivery{signed: true}, allow: true},
		{name: "MissingEncryptedAllowed", have: remove, delivery: delivery{encrypted: true}, allow: true},
		{
			name: "MissingSignedStatus",
			have: func(response, issuer *etree.Element) {
				response.RemoveChild(issuer)
				response.FindElement("./Status/StatusCode").CreateAttr("Value", saml.StatusResponder)
			},
			delivery: delivery{signed: true},
			expected: missing,
		},
		{
			name:     "AnotherAllowed",
			have:     func(_, issuer *etree.Element) { issuer.SetText("https://other.example.com") },
			delivery: delivery{signed: true},
			allow:    true,
			expected: "response Issuer does not match the IDP metadata",
		},
		{
			name:     "EmptyAllowed",
			have:     func(_, issuer *etree.Element) { issuer.SetText("") },
			delivery: delivery{signed: true},
			allow:    true,
			expected: "response Issuer does not match the IDP metadata",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)
			spConfig(test.sp).AllowMissingResponseIssuer = tc.allow

			assertion := test.sign(t, test.assertion(t, "id-assertion", loginRequestID))
			if tc.delivery.encrypted {
				assertion = test.encrypt(t, assertion)
			}

			response := test.unsignedResponse(t, loginRequestID, assertion)
			if tc.have != nil {
				tc.have(response, response.FindElement("./Issuer"))
			}

			if tc.delivery.signed {
				response = test.sign(t, response)
			}

			var (
				parsed *saml.Assertion
				err    error
			)

			switch {
			case tc.delivery.artifact:
				parsed, err = test.parseArtifact(t, test.sign(t, test.artifactResponse(t, response)))
			case tc.delivery.simple:
				parsed, err = test.parseSimpleSigned(t, response)
			default:
				parsed, err = test.parse(t, response, loginRequestID)
			}

			if tc.expected == "" {
				require.NoError(t, privateError(err))
				assert.NotNil(t, parsed)

				return
			}

			require.ErrorIs(t, err, saml.ErrIssuerMismatch)
			assert.Nil(t, parsed)
			assert.ErrorContains(t, privateError(err), tc.expected)
		})
	}
}
