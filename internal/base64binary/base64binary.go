// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package base64binary decodes values of the XML Schema type base64Binary, such as the CipherValue of XML Encryption
// and the SignatureValue, DigestValue and X509Certificate of XML Signature.
package base64binary

import "encoding/base64"

// RemoveWhiteSpace returns value without what XML 1.0 §2.3 has as white space, which may be anywhere in a value of the
// type base64Binary (XML Schema Part 2 §3.2.16), as one that is wrapped and indented has it. Other characters, such as
// a no-break space, are kept, so that a value holding one doesn't decode.
func RemoveWhiteSpace(value string) string {
	return whiteSpaceRemover.Replace(value)
}

// Decode decodes value, a base64Binary, without the white space that RemoveWhiteSpace removes.
func Decode(value string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(RemoveWhiteSpace(value))
}
