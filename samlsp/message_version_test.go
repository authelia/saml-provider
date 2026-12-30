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

func TestSPRefusesAnotherVersion(t *testing.T) {
	const version = "Version"

	versions := []struct {
		name     string
		have     func(el *etree.Element)
		expected string
	}{
		{name: "2.0", have: func(*etree.Element) {}},
		{name: "1.1", have: func(el *etree.Element) { el.CreateAttr(version, "1.1") }, expected: `is "1.1", not 2.0`},
		{name: "2.1", have: func(el *etree.Element) { el.CreateAttr(version, "2.1") }, expected: `is "2.1", not 2.0`},
		{name: "3.0", have: func(el *etree.Element) { el.CreateAttr(version, "3.0") }, expected: `is "3.0", not 2.0`},
		{name: "Missing", have: func(el *etree.Element) { el.RemoveAttr(version) }, expected: `is "", not 2.0`},
	}

	testCases := []struct {
		name     string
		have     func(t *testing.T, test *loginResponseTest, change func(el *etree.Element)) error
		expected string
	}{
		{
			name: "Response",
			have: func(t *testing.T, test *loginResponseTest, change func(el *etree.Element)) error {
				response := test.unsignedResponse(t, loginRequestID, test.assertion(t, "id-assertion", loginRequestID))
				change(response)

				_, err := test.parse(t, test.sign(t, response), loginRequestID)

				return err
			},
			expected: "the version of the response ",
		},
		{
			name: "UnsignedResponse",
			have: func(t *testing.T, test *loginResponseTest, change func(el *etree.Element)) error {
				response := test.unsignedResponse(t, loginRequestID, test.sign(t, test.assertion(t, "id-assertion", loginRequestID)))
				change(response)

				_, err := test.parse(t, response, loginRequestID)

				return err
			},
			expected: "the version of the response ",
		},
		{
			name: "Assertion",
			have: func(t *testing.T, test *loginResponseTest, change func(el *etree.Element)) error {
				assertion := test.assertion(t, "id-assertion", loginRequestID)
				change(assertion)

				_, err := test.parse(t, test.response(t, loginRequestID, assertion), loginRequestID)

				return err
			},
			expected: "the version of the assertion ",
		},
		{
			name: "ArtifactResponse",
			have: func(t *testing.T, test *loginResponseTest, change func(el *etree.Element)) error {
				message := test.artifactResponse(t, test.response(t, loginRequestID, test.assertion(t, "id-assertion", loginRequestID)))
				change(message)

				_, err := test.parseArtifact(t, message)

				return err
			},
			expected: "the version of the artifact response ",
		},
		{
			name: "LogoutResponse",
			have: func(t *testing.T, test *loginResponseTest, change func(el *etree.Element)) error {
				message := test.logoutResponse(t)
				change(message)

				return test.parseLogout(t, test.sign(t, message))
			},
			expected: "the version of the logout response ",
		},
	}

	for _, tc := range testCases {
		for _, version := range versions {
			t.Run(tc.name+"/"+version.name, func(t *testing.T) {
				err := tc.have(t, newLoginResponseTest(t), version.have)
				if version.expected == "" {
					require.NoError(t, privateError(err))

					return
				}

				require.ErrorIs(t, err, saml.ErrVersionMismatch)
				assert.EqualError(t, privateError(err), tc.expected+version.expected)
			})
		}
	}
}
