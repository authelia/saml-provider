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

	"authelia.com/provider/saml/internal/xmlutil"
)

func TestAttributeValueType(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "ShouldWriteXSString", have: "xs:string", expected: "xs:string"},
		{name: "ShouldWriteXSDStringWithDeclaredPrefix", have: "xsd:string", expected: "xs:string"},
		{name: "ShouldOmitUnknownPrefix", have: "dce:DCEValueType"},
		{name: "ShouldOmitTypeWithoutPrefix", have: "string"},
		{name: "ShouldOmitTypeWithoutName", have: "xs:"},
		{name: "ShouldOmitEmptyType"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			value := AttributeValue{Type: tc.have, Value: "example"}

			element := value.Element()
			assert.Equal(t, tc.expected, element.SelectAttrValue("xsi:type", ""))
			assert.Equal(t, xmlutil.XSNamespace, element.SelectAttrValue("xmlns:xs", ""))

			marshalled, err := xml.Marshal(value)
			require.NoError(t, err)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(marshalled))
			assert.Equal(t, tc.expected, doc.Root().SelectAttrValue("xsi:type", ""))
			assert.Equal(t, "example", doc.Root().Text())
		})
	}
}
