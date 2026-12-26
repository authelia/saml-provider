// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"encoding/xml"

	"authelia.com/provider/saml"
)

func x500EncodingAttr() xml.Attr {
	return xml.Attr{Name: xml.Name{Space: saml.X500AttributeNamespace, Local: "Encoding"}, Value: "LDAP"}
}
