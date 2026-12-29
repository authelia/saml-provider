// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlutil

import (
	"unicode"
)

// XMLWhiteSpace is the white space of XML, which XML Schema collapses in a value of any type but a string, so that
// around the value is not part of it.
const XMLWhiteSpace = " \t\r\n"

// SAMLAssertionNamespace is the namespace of the SAML assertions.
const SAMLAssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion"

// XMLDSigNamespace is the namespace of XML Signature.
const XMLDSigNamespace = "http://www.w3.org/2000/09/xmldsig#"

// CanonicalizerPrefixList is the prefix list of the exclusive canonicalization of what a provider signs. It must be
// empty, as various implementations do not appear to support a prefix list that is not.
const CanonicalizerPrefixList = ""

// SOAPEnvelopeNS is the namespace of the SOAP 1.1 envelope.
const SOAPEnvelopeNS = "http://schemas.xmlsoap.org/soap/envelope/"

// SAMLProtocolNS is the namespace of the SAML protocol messages.
const SAMLProtocolNS = "urn:oasis:names:tc:SAML:2.0:protocol"

// MetadataNamespace is the namespace of the elements of SAML metadata.
const MetadataNamespace = "urn:oasis:names:tc:SAML:2.0:metadata"

// nameStartChars are the NameStartChar of XML 1.0 §2.3, but for the colon.
var nameStartChars = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 'A', Hi: 'Z', Stride: 1},
		{Lo: '_', Hi: '_', Stride: 1},
		{Lo: 'a', Hi: 'z', Stride: 1},
		{Lo: 0xC0, Hi: 0xD6, Stride: 1},
		{Lo: 0xD8, Hi: 0xF6, Stride: 1},
		{Lo: 0xF8, Hi: 0x2FF, Stride: 1},
		{Lo: 0x370, Hi: 0x37D, Stride: 1},
		{Lo: 0x37F, Hi: 0x1FFF, Stride: 1},
		{Lo: 0x200C, Hi: 0x200D, Stride: 1},
		{Lo: 0x2070, Hi: 0x218F, Stride: 1},
		{Lo: 0x2C00, Hi: 0x2FEF, Stride: 1},
		{Lo: 0x3001, Hi: 0xD7FF, Stride: 1},
		{Lo: 0xF900, Hi: 0xFDCF, Stride: 1},
		{Lo: 0xFDF0, Hi: 0xFFFD, Stride: 1},
	},
	R32: []unicode.Range32{
		{Lo: 0x10000, Hi: 0xEFFFF, Stride: 1},
	},
}

// XSNamespace is the namespace of XML Schema.
const XSNamespace = "http://www.w3.org/2001/XMLSchema"

// SAMLProtocolNamespace is the namespace of the SAML protocol messages.
const SAMLProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol"

// XSINamespace is the namespace of the attributes of XML Schema in an instance document, such as xsi:type.
const XSINamespace = "http://www.w3.org/2001/XMLSchema-instance"

// XMLNamespace is the namespace of the xml prefix, such as that of xml:lang.
const XMLNamespace = "http://www.w3.org/XML/1998/namespace"

// AttributeExtNamespace is the namespace of the XML attributes of the SAML V2.0 Attribute Extensions.
const AttributeExtNamespace = "urn:oasis:names:tc:SAML:attribute:ext"
