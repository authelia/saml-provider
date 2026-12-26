// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package xmlenc is a partial implementation of XML Encryption, as described in
// https://www.w3.org/TR/2002/REC-xmlenc-core-20021210/Overview.html and in XML Encryption 1.1,
// https://www.w3.org/TR/xmlenc-core1/. The purpose of this implementation is to support encrypted SAML assertions,
// and the EncryptedID and EncryptedAttribute elements of SAML.
//
// It has the block ciphers AES-128/192/256-CBC and -GCM ([CBC] and [GCM]), and 3DES ([TripleDES]), the key transports
// RSA-OAEP-MGF1P and the RSA-OAEP of XML Encryption 1.1 with the SHA-1, SHA-256, SHA-384 and SHA-512 digests ([RSA]),
// and RSA PKCS#1 v1.5 ([PKCS1v15]), the ephemeral-static ECDH-ES key agreement with ConcatKDF on P-256, P-384 and
// P-521 ([ECDHES]), and the AES key wraps ([AESKeyWrap]). [Decrypt] decrypts with the [Decrypter] that is registered for
// the algorithm of an element, with an RSA private key, or with the private key of the recipient of a key agreement,
// which is an *[ecdsa.PrivateKey], an *[ecdh.PrivateKey] or a [KeyAgreer] for a key in an HSM.
//
// Package [authelia.com/provider/saml] only encrypts and decrypts with the algorithms that its settings allow, whatever is
// registered here. It never encrypts with 3DES or RSA PKCS#1 v1.5, and only decrypts with them if a service provider lists them.
package xmlenc
