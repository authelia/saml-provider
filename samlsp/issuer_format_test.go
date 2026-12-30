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

func TestSPRefusesAnotherIssuerFormat(t *testing.T) {
	formats := []struct {
		name     string
		have     func(issuer *etree.Element)
		expected bool
	}{
		{name: "Omitted", have: func(issuer *etree.Element) { issuer.RemoveAttr("Format") }, expected: true},
		{name: "Entity", have: func(issuer *etree.Element) { issuer.CreateAttr("Format", string(saml.EntityNameIDFormat)) }, expected: true},
		{name: "Unspecified", have: func(issuer *etree.Element) { issuer.CreateAttr("Format", string(saml.UnspecifiedNameIDFormat)) }},
		{name: "EmailAddress", have: func(issuer *etree.Element) { issuer.CreateAttr("Format", string(saml.EmailAddressNameIDFormat)) }},
	}

	testCases := []struct {
		name     string
		have     func(t *testing.T, test *loginResponseTest, change func(issuer *etree.Element)) error
		expected string
	}{
		{
			name: "Response",
			have: func(t *testing.T, test *loginResponseTest, change func(issuer *etree.Element)) error {
				response := test.unsignedResponse(t, loginRequestID, test.assertion(t, "id-assertion", loginRequestID))
				change(response.FindElement("./Issuer"))

				_, err := test.parse(t, test.sign(t, response), loginRequestID)

				return err
			},
			expected: "the response has an issuer",
		},
		{
			name: "Assertion",
			have: func(t *testing.T, test *loginResponseTest, change func(issuer *etree.Element)) error {
				assertion := test.assertion(t, "id-assertion", loginRequestID)
				change(assertion.FindElement("./Issuer"))

				_, err := test.parse(t, test.response(t, loginRequestID, assertion), loginRequestID)

				return err
			},
			expected: "the assertion has an issuer",
		},
		{
			name: "ArtifactResponse",
			have: func(t *testing.T, test *loginResponseTest, change func(issuer *etree.Element)) error {
				message := test.artifactResponse(t, test.response(t, loginRequestID, test.assertion(t, "id-assertion", loginRequestID)))
				change(message.FindElement("./Issuer"))

				_, err := test.parseArtifact(t, message)

				return err
			},
			expected: "the artifact response has an issuer",
		},
		{
			name: "LogoutResponse",
			have: func(t *testing.T, test *loginResponseTest, change func(issuer *etree.Element)) error {
				message := test.logoutResponse(t)
				change(message.FindElement("./Issuer"))

				return test.parseLogout(t, test.sign(t, message))
			},
			expected: "the logout response has an issuer",
		},
	}

	for _, tc := range testCases {
		for _, format := range formats {
			t.Run(tc.name+"/"+format.name, func(t *testing.T) {
				err := tc.have(t, newLoginResponseTest(t), format.have)
				if format.expected {
					require.NoError(t, privateError(err))

					return
				}

				require.ErrorIs(t, err, saml.ErrIssuerMismatch)
				assert.EqualError(t, privateError(err), tc.expected+" which is not of the entity format")
			})
		}
	}
}

func TestSPRequiresTheIssuerOfAnArtifactResponse(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(message, issuer *etree.Element)
		signed   bool
		expected bool
	}{
		{name: "Present", have: func(_, _ *etree.Element) {}, expected: true},
		{name: "PresentSigned", have: func(_, _ *etree.Element) {}, signed: true, expected: true},
		{name: "Missing", have: func(message, issuer *etree.Element) { message.RemoveChild(issuer) }},
		{name: "MissingSigned", have: func(message, issuer *etree.Element) { message.RemoveChild(issuer) }, signed: true},
		{name: "Empty", have: func(_, issuer *etree.Element) { issuer.SetText("") }},
		{name: "Another", have: func(_, issuer *etree.Element) { issuer.SetText("https://other.example.com") }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)

			message := test.artifactResponse(t, test.response(t, loginRequestID, test.assertion(t, "id-assertion", loginRequestID)))
			tc.have(message, message.FindElement("./Issuer"))

			if tc.signed {
				message = test.sign(t, message)
			}

			assertion, err := test.parseArtifact(t, message)
			if tc.expected {
				require.NoError(t, privateError(err))
				assert.NotNil(t, assertion)

				return
			}

			require.ErrorIs(t, err, saml.ErrIssuerMismatch)
			assert.Nil(t, assertion)
			assert.ErrorContains(t, privateError(err), "artifact response Issuer does not match the IDP metadata")
		})
	}
}
