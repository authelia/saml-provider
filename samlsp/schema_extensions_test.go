// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"encoding/xml"

	"authelia.com/provider/saml"
)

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
