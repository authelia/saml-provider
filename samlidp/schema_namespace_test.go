// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseResponseIgnoresNameIDOfOtherNamespace(t *testing.T) {
	testCases := []struct {
		name     string
		mutate   func(t *testing.T, subjectEl *etree.Element)
		expected *string
	}{
		{
			"in place of the NameID",
			func(t *testing.T, subjectEl *etree.Element) {
				nameIDEl := subjectEl.SelectElement("NameID")
				require.NotNil(t, nameIDEl)

				index := nameIDEl.Index()
				subjectEl.RemoveChildAt(index)
				subjectEl.InsertChildAt(index, foreignNameID())
			},
			nil,
		},
		{
			"after the NameID",
			func(t *testing.T, subjectEl *etree.Element) {
				nameIDEl := subjectEl.SelectElement("NameID")
				require.NotNil(t, nameIDEl)

				subjectEl.InsertChildAt(nameIDEl.Index()+1, foreignNameID())
			},
			new(encryptedPartsSession.NameID),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, req := encryptedPartsRequest(t)

			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, encryptedPartsSession))

			assertionEl := mustElement(req.Assertion.Element())
			subjectEl := assertionEl.SelectElement("saml:Subject")
			require.NotNil(t, subjectEl)
			tc.mutate(t, subjectEl)

			signingContext, err := req.IDP.defaultSigningContext(context.Background(), &signingExchange{})
			require.NoError(t, err)

			signed, err := signingContext.SignEnveloped(assertionEl)
			require.NoError(t, err)

			signatureEl := signed.Child[len(signed.Child)-1]
			signed.RemoveChildAt(len(signed.Child) - 1)
			signed.InsertChildAt(signed.SelectElement("saml:Issuer").Index()+1, signatureEl)

			req.assertionEl = signed
			require.NoError(t, req.MakeResponse())

			doc := etree.NewDocument()
			doc.SetRoot(req.responseEl)

			body, err := doc.WriteToBytes()
			require.NoError(t, err)
			require.Contains(t, string(body), `<x:NameID xmlns:x="urn:evil">mallory</x:NameID>`)

			assertion, err := test.SP.ParseXMLResponse(context.Background(), body, []string{"id-request"}, spConfig(&test.SP).AcsURL)
			require.NoError(t, err)
			require.NotNil(t, assertion.Assertion().Subject)

			if tc.expected == nil {
				assert.Nil(t, assertion.Assertion().Subject.NameID)
			} else {
				require.NotNil(t, assertion.Assertion().Subject.NameID)
				assert.Equal(t, *tc.expected, assertion.Assertion().Subject.NameID.Value)
			}
		})
	}
}

func foreignNameID() *etree.Element {
	el := etree.NewElement("x:NameID")
	el.CreateAttr("xmlns:x", "urn:evil")
	el.SetText("mallory")

	return el
}
