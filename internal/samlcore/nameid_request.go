// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"fmt"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xmlutil"
)

// CheckIssuerFormat returns an error if the Issuer of a message, which what names in the error, has a Format other
// than that of an entity, which is also the Format of an Issuer that has none (SAMLCore §2.2.5). The profiles for
// single sign-on, single logout, artifact resolution and name identifier management each require this of their
// messages (SAMLProfiles §4.1.4.1, §4.4.4.1, §4.4.4.2, §4.5.4.1, §4.5.4.2 and §5.4.1). That of the assertion query
// and request protocol doesn't require it of a request (SAMLProfiles §6.4.1). White space around the Format is not
// part of it, as it is an anyURI.
func CheckIssuerFormat(what string, issuer *saml.Issuer) error {
	if format := strings.Trim(issuer.Format, " \t\r\n"); format != "" && format != string(saml.EntityNameIDFormat) {
		return fmt.Errorf("%s has an issuer which is not of the entity format", what)
	}

	return nil
}

// IsAuthenticatedEncryption reports whether the EncryptedData of encryptedEl is encrypted with a block cipher in
// GCM mode, which protects the integrity of what it encrypts, unlike one in CBC mode (errata E93). The EncryptedData
// is found as elementDecrypter.decrypt finds it, by its namespace, so that it is the one which is decrypted and not
// an element of another namespace with the same name before it.
//
// ASVS v5.0.0-11.3.3: encrypted data has to be protected against modification, and this tells whether its cipher does
// so by itself or it needs a signature.
func IsAuthenticatedEncryption(encryptedEl *etree.Element) bool {
	encryptedDataEl, err := xmlutil.FindOneChild(encryptedEl, xmlencNamespace, "EncryptedData")

	return err == nil && IsAuthenticatedEncryptionData(encryptedDataEl)
}

// IsAuthenticatedEncryptionData reports whether encryptedDataEl, an EncryptedData, names a block cipher in GCM mode
// as its EncryptionMethod, which is found as xmlenc.Decrypt finds it.
func IsAuthenticatedEncryptionData(encryptedDataEl *etree.Element) bool {
	methodEl := encryptedDataEl.FindElement("./EncryptionMethod")

	return methodEl != nil && strings.HasSuffix(methodEl.SelectAttrValue("Algorithm", ""), "-gcm")
}
