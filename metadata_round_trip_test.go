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

func TestParsedMetadataIsWrittenWithoutItsSignatures(t *testing.T) {
	var metadata EntitiesDescriptor
	require.NoError(t, xml.Unmarshal([]byte(signedDescriptorsMetadata), &metadata))

	root := marshalledMetadata(t, &metadata)
	assert.Empty(t, root.FindElements("//Signature"))
	assert.Len(t, root.FindElements("//AffiliateMember"), 1)
	assert.Len(t, root.FindElements("//SingleSignOnService"), 1)
}

func TestMetadataAttributesRoundTrip(t *testing.T) {
	var metadata EntityDescriptor
	require.NoError(t, xml.Unmarshal([]byte(attributesMetadata), &metadata))

	expected := []Attribute{{
		Name:       "eduPersonAffiliation",
		NameFormat: uriAttrNameFormat,
		Values:     []AttributeValue{{Value: "member"}, {Type: "xs:string", Value: "staff"}},
	}}
	assert.Equal(t, expected, metadata.IDPSSODescriptors[0].Attributes)
	assert.Equal(t, expected, metadata.AttributeAuthorityDescriptors[0].Attributes)

	root := marshalledMetadata(t, &metadata)

	attributes := root.FindElements("//Attribute")
	require.Len(t, attributes, 2)

	for _, attribute := range attributes {
		assert.Equal(t, "urn:oasis:names:tc:SAML:2.0:assertion", attribute.NamespaceURI())

		values := attribute.ChildElements()
		require.Len(t, values, 2)
		assert.Nil(t, values[0].SelectAttr("type"))

		valueType := values[1].SelectAttr("xsi:type")
		require.NotNil(t, valueType)
		assert.Equal(t, "xs:string", valueType.Value)
		assert.Equal(t, xmlutil.XSINamespace, valueType.NamespaceURI())
		assert.Equal(t, "http://www.w3.org/2001/XMLSchema", values[1].SelectAttrValue("xmlns:xs", ""))
	}

	data, err := xml.Marshal(&metadata)
	require.NoError(t, err)

	var again EntityDescriptor
	require.NoError(t, xml.Unmarshal(data, &again))
	assert.Equal(t, metadata, again)
}

func marshalledMetadata(t *testing.T, metadata any) *etree.Element {
	t.Helper()

	data, err := xml.Marshal(metadata)
	require.NoError(t, err)

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromBytes(data))

	return doc.Root()
}
