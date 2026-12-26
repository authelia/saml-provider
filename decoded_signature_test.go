// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodedSignatureIsNotWritten(t *testing.T) {
	signature := `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo/><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>`

	testCases := []struct {
		name    string
		have    string
		element func(data []byte) (*etree.Element, error)
	}{
		{
			name: "ShouldWriteRequest",
			have: `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="a" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">` + signature + `</samlp:LogoutRequest>`,
			element: func(data []byte) (*etree.Element, error) {
				var request LogoutRequest

				err := xml.Unmarshal(data, &request)

				return request.Element(), err
			},
		},
		{
			name: "ShouldWriteResponse",
			have: `<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="a" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">` + signature + `</samlp:LogoutResponse>`,
			element: func(data []byte) (*etree.Element, error) {
				var response LogoutResponse

				err := xml.Unmarshal(data, &response)

				return response.Element(), err
			},
		},
		{
			name: "ShouldWriteAssertion",
			have: `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">` + signature + `</saml:Assertion>`,
			element: func(data []byte) (*etree.Element, error) {
				var assertion Assertion

				if err := xml.Unmarshal(data, &assertion); err != nil {
					return nil, err
				}

				return assertion.Element()
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			element, err := tc.element([]byte(tc.have))
			require.NoError(t, err)

			written := etree.NewDocument()
			written.SetRoot(element)

			data, err := written.WriteToBytes()
			require.NoError(t, err)

			read := etree.NewDocument()
			require.NoError(t, read.ReadFromBytes(data))
			assert.Equal(t, "a", read.Root().SelectAttrValue("ID", ""))
			assert.Nil(t, read.FindElement("//Signature"))
		})
	}
}
