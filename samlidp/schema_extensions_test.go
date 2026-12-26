// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"encoding/xml"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

func TestProtocolExtensionsCheck(t *testing.T) {
	var none *saml.ProtocolExtensions
	assert.NoError(t, checkProtocolExtensions(none))
	assert.NoError(t, checkProtocolExtensions(extensionsTestValue()))

	testCases := []struct {
		name     string
		have     *saml.ProtocolExtensions
		expected string
	}{
		{"Empty", &saml.ProtocolExtensions{}, "at least one element"},
		{"NoNamespace", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{XMLName: xml.Name{Local: "Hint"}}}}, "in no namespace"},
		{"AssertionNamespace", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{XMLName: xml.Name{Space: samlcore.SamlAssertionNS, Local: "Hint"}}}}, "SAML namespace"},
		{"ProtocolNamespace", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{XMLName: xml.Name{Space: xmlutil.SAMLProtocolNS, Local: "Hint"}}}}, "SAML namespace"},
		{"EmptyName", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{XMLName: xml.Name{Space: extensionsTestNamespace}}}}, "not a valid XML name"},
		{"InvalidName", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{XMLName: xml.Name{Space: extensionsTestNamespace, Local: "1Hint"}}}}, "not a valid XML name"},
		{"InvalidUTF8Name", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{XMLName: xml.Name{Space: extensionsTestNamespace, Local: "\xff"}}}}, "not a valid XML name"},
		{"InvalidUTF8ChildName", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{
			XMLName:  xml.Name{Space: extensionsTestNamespace, Local: "Hint"},
			Children: []saml.ExtensionElement{{XMLName: xml.Name{Space: extensionsTestNamespace, Local: "Va\xfflue"}}},
		}}}, "not a valid XML name"},
		{"InvalidUTF8AttributeName", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{
			XMLName: xml.Name{Space: extensionsTestNamespace, Local: "Hint"},
			Attrs:   []xml.Attr{{Name: xml.Name{Local: "\xff"}, Value: "c"}},
		}}}, "not a valid XML name"},
		{"PrefixedName", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{XMLName: xml.Name{Space: extensionsTestNamespace, Local: "x:Hint"}}}}, "not a valid XML name"},
		{"InvalidChildName", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{
			XMLName:  xml.Name{Space: extensionsTestNamespace, Local: "Hint"},
			Children: []saml.ExtensionElement{{XMLName: xml.Name{Space: extensionsTestNamespace, Local: "Va lue"}}},
		}}}, `"Va lue" is not a valid XML name`},
		{"InvalidAttributeName", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{
			XMLName: xml.Name{Space: extensionsTestNamespace, Local: "Hint"},
			Attrs:   []xml.Attr{{Name: xml.Name{Local: "a=b"}, Value: "c"}},
		}}}, "not a valid XML name"},
		{"NamespaceDeclaration", &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{
			XMLName: xml.Name{Space: extensionsTestNamespace, Local: "Hint"},
			Attrs:   []xml.Attr{{Name: xml.Name{Local: "xmlns"}, Value: "urn:example:other"}},
		}}}, "namespace declaration"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorContains(t, checkProtocolExtensions(tc.have), tc.expected)
		})
	}
}

func TestProtocolExtensionsCheckAcceptsValidNames(t *testing.T) {
	extensions := &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{{
		XMLName:  xml.Name{Space: extensionsTestNamespace, Local: "_Hint-1.é"},
		Attrs:    []xml.Attr{{Name: xml.Name{Space: xmlutil.XMLNamespace, Local: "lang"}, Value: "en"}},
		Children: []saml.ExtensionElement{{XMLName: xml.Name{Space: extensionsTestNamespace, Local: "Value"}}},
	}}}

	assert.NoError(t, checkProtocolExtensions(extensions))
}

func TestProtocolExtensionsCloneSharesNothing(t *testing.T) {
	original := extensionsTestValue()
	clone := cloneProtocolExtensions(original)
	assert.Equal(t, clone, original)

	clone.Elements[0].Attrs[0].Value = "changed"
	clone.Elements[0].Children[0].Content = "changed"

	assert.Equal(t, original, extensionsTestValue())
}

func extensionsTestValue() *saml.ProtocolExtensions {
	return &saml.ProtocolExtensions{Elements: []saml.ExtensionElement{
		{
			XMLName: xml.Name{Space: extensionsTestNamespace, Local: "Hint"},
			Attrs: []xml.Attr{
				{Name: xml.Name{Local: "kind"}, Value: "a"},
				{Name: xml.Name{Space: x500Namespace, Local: "Encoding"}, Value: "LDAP"},
			},
			Children: []saml.ExtensionElement{{XMLName: xml.Name{Space: extensionsTestNamespace, Local: "Value"}, Content: "42"}},
		},
		{XMLName: xml.Name{Space: "urn:example:other", Local: "Flag"}},
	}}
}

func attributeExtValue() saml.Attribute {
	return saml.Attribute{
		FriendlyName:   "givenName",
		Name:           "urn:oid:2.5.4.42",
		NameFormat:     "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
		OriginalIssuer: "https://idp.example.com/saml",
		LastModified:   time.Date(2008, 10, 31, 12, 46, 2, 0, time.UTC),
		Attrs:          []xml.Attr{{Name: xml.Name{Space: x500Namespace, Local: "Encoding"}, Value: "LDAP"}},
		Values:         []saml.AttributeValue{{Value: "Scott"}},
	}
}
