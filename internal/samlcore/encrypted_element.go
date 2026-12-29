// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
	"authelia.com/provider/saml/xmlenc"
)

// ElementEncrypter encrypts SAML elements to one entity, as SAMLCore §6.1 describes: the EncryptedData takes the
// place of the element, with its EncryptedKey inside it, which errata E43 allows.
type ElementEncrypter struct {
	// certificate holds the key of the entity, from the KeyDescriptor of its metadata. It is nil when the metadata
	// gives the key only as a ds:KeyValue (MetaIOP §2.5.1).
	Certificate *x509.Certificate

	// publicKey is the key of the entity, which is encrypted to when there is no certificate: an *rsa.PublicKey or
	// an *ecdsa.PublicKey for ECDH-ES, which the EncryptedKey then identifies by its ds:KeyValue, as the metadata
	// does, or a key of crypto/mlkem, which the EncryptedKey doesn't identify.
	PublicKey crypto.PublicKey

	// encrypter has the key transport or key agreement and content encryption algorithms negotiated with the
	// entity: an xmlenc.RSA for an RSA key, an xmlenc.ECDHES for an elliptic curve key, and an xmlenc.MLKEM for
	// an ML-KEM key.
	Encrypter xmlenc.Encrypter

	// recipient is the identifier of the entity, written as the Recipient of the EncryptedKey (SAMLCore §2.2.4).
	Recipient string
}

// Encrypt returns a SAML element named tag, of the EncryptedElementType of SAMLCore §2.2.4, which holds
// plaintext. Each call uses a new content encryption key and a new IV or nonce, so the ciphertext is unique to
// it, as §2.2.4 requires. The plaintext must declare the namespaces it uses, because it stands alone once
// decrypted, and may not have a character that XML can't have, as checkXMLCharacters describes.
func (e *ElementEncrypter) Encrypt(tag string, plaintext *etree.Element) (*etree.Element, error) {
	if err := CheckXMLCharacters(plaintext); err != nil {
		return nil, err
	}

	doc := etreeutils.NewDocumentWithRoot(plaintext)

	buf, err := doc.WriteToBytes()
	if err != nil {
		return nil, err
	}

	// The key is given in the form the metadata has it, which is the form the EncryptedKey identifies it in.
	var recipientKey any = e.PublicKey
	if e.Certificate != nil {
		recipientKey = e.Certificate
	}

	encryptedDataEl, err := e.Encrypter.Encrypt(recipientKey, buf, nil)
	if err != nil {
		return nil, err
	}

	// SAMLCore §6.1: the Type SHOULD be used, and MUST be this value.
	encryptedDataEl.CreateAttr("Type", XmlencElementType)

	// SAMLCore §2.2.4 and §2.7.3.2: each wrapped key SHOULD name the entity it was encrypted for.
	if encryptedKeyEl := encryptedDataEl.FindElement("./KeyInfo/EncryptedKey"); encryptedKeyEl != nil && e.Recipient != "" {
		encryptedKeyEl.CreateAttr("Recipient", e.Recipient)
	}

	el := etree.NewElement("saml:" + tag)
	el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)
	el.AddChild(encryptedDataEl)

	return el, nil
}

// EncryptNameID returns the EncryptedID element of SAMLCore §2.2.4 for nameID. It must take the place of the
// NameID before the assertion or message that contains it is signed (SAMLCore §6.2).
func (e *ElementEncrypter) EncryptNameID(nameID *saml.NameID) (*etree.Element, error) {
	el := nameID.Element()
	el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)

	return e.Encrypt("EncryptedID", el)
}

// EncryptAttribute returns the EncryptedAttribute element of SAMLCore §2.7.3.2 for attribute. It must take the
// place of the Attribute before the assertion that contains it is signed (SAMLCore §6.2).
func (e *ElementEncrypter) EncryptAttribute(attribute *saml.Attribute) (*etree.Element, error) {
	el := attribute.Element()
	el.CreateAttr("xmlns:saml", xmlutil.SAMLAssertionNamespace)

	return e.Encrypt("EncryptedAttribute", el)
}

// ElementDecrypter decrypts SAML elements of the EncryptedElementType of SAMLCore §2.2.4 which were encrypted to
// this entity. It must only be given an element that is covered by a verified signature or was received from an
// authenticated peer, as errata E93 asks, because the block ciphers in CBC mode don't protect their own integrity.
type ElementDecrypter struct {
	// keys are the private keys of this entity, in the order to try them. See candidateKeys.
	Keys []DecryptionKey

	// recipient is the identifier of this entity, which selects among several EncryptedKey elements.
	Recipient string

	// policy restricts the algorithms that are accepted. Nil accepts every algorithm registered with xmlenc.
	Policy *EncryptionPolicy

	// uncovered says that no verified signature covers the elements that are decrypted, and that they were not
	// received from an authenticated peer. Only a block cipher in GCM mode, which protects the integrity of what it
	// encrypts, is then decrypted, and one in CBC mode is refused before any key is decrypted (errata E93). A
	// ciphertext that might have been tampered with then tells nothing about what it decrypts to, whatever error
	// would follow its decryption. A key that is transported with RSA PKCS #1 v1.5 is refused too, as its padding is
	// an oracle in the same way.
	//
	// ASVS v5.0.0-11.3.3, v5.0.0-11.2.5: data without integrity protection must not be decrypted as it is, nor serve as
	// a padding oracle, so what no verified signature covers has to be encrypted with GCM.
	Uncovered bool
}

// Decrypt returns the element that encryptedEl holds, parsed on its own. The key is taken from an EncryptedKey
// inside the EncryptedData or beside it. One that the receiver would have to find by other means isn't supported.
func (d ElementDecrypter) Decrypt(encryptedEl *etree.Element) (*etree.Element, error) {
	encryptedDataEl, err := xmlutil.FindOneChild(encryptedEl, xmlencNamespace, "EncryptedData")
	if err != nil {
		return nil, err
	}

	// SAMLCore §6.1: the Type may be omitted, and otherwise MUST be this value.
	if t := encryptedDataEl.SelectAttrValue("Type", XmlencElementType); t != XmlencElementType {
		return nil, fmt.Errorf("the EncryptedData has the Type %q, which is not an element", t)
	}

	if d.Policy != nil {
		if err = d.Policy.acceptsContentEncryption(encryptedDataEl); err != nil {
			return nil, err
		}
	}

	if d.Uncovered && !IsAuthenticatedEncryptionData(encryptedDataEl) {
		return nil, errors.New("the EncryptedData is not encrypted with a block cipher in GCM mode, and is not covered by a verified signature")
	}

	encryptedKeyEls, err := d.encryptedKeys(encryptedEl, encryptedDataEl)
	if err != nil {
		return nil, err
	}

	if len(encryptedKeyEls) == 0 {
		return nil, errors.New("the EncryptedData has no EncryptedKey")
	}

	key, err := d.decryptKey(encryptedKeyEls)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt key from response: %s", err)
	}

	// The content encryption key is decrypted above, with each of the keys of this entity that may hold it, so xmlenc
	// is given the EncryptedData without the EncryptedKey that it would decrypt with a single key.
	dataEl := encryptedDataEl.Copy()
	for _, keyInfoEl := range dataEl.FindElements("./KeyInfo") {
		dataEl.RemoveChild(keyInfoEl)
	}

	plaintext, err := xmlenc.Decrypt(key, dataEl)
	if err != nil {
		return nil, err
	}

	if err := xmlrv.Validate(plaintext); err != nil {
		return nil, plaintextError(encryptedEl, fmt.Errorf("plaintext response contains invalid XML: %w", err))
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(plaintext); err != nil {
		return nil, plaintextError(encryptedEl, fmt.Errorf("cannot parse plaintext response: %w", err))
	}

	if doc.Root() == nil {
		return nil, plaintextError(encryptedEl, errors.New("plaintext response has no element"))
	}

	return doc.Root(), nil
}

// plaintextError returns err, which refuses the plaintext of encryptedEl, when encryptedEl is encrypted with a
// block cipher in GCM mode, and xmlenc.ErrDecryptionFailed otherwise. CBC doesn't protect the integrity of what it
// encrypts, so a sender of modified ciphertexts would learn from any other error that one decrypted to valid
// padding, and from the reason the plaintext is refused, whether it is well-formed XML, which is what the attacks
// on XML Encryption in CBC mode (Jager and Somorovsky, 2011) learn from. The plaintext of GCM is that of whoever
// holds the key, so it is refused with the reason.
//
// ASVS v5.0.0-11.2.5: an error of decryption must not enable an oracle, so for CBC what is wrong with the plaintext is
// not told apart from wrong padding.
func plaintextError(encryptedEl *etree.Element, err error) error {
	if IsAuthenticatedEncryption(encryptedEl) {
		return err
	}

	return xmlenc.ErrDecryptionFailed
}

// encryptedKeys returns the EncryptedKey elements inside encryptedDataEl and beside it, in the order to try them, and
// no more than maxEncryptedKeys of them. There is one for each recipient of an element that is encrypted to several.
// Errata E43 allows both places, and has the EncryptedData reference a key beside it with a RetrievalMethod. When any
// of these names a key that is present, the keys beside it that none names are left out. E43 describes the Recipient
// as a hint to which key is meant for whom: those for this entity come first, then those which name no recipient, then
// the rest.
func (d ElementDecrypter) encryptedKeys(encryptedEl, encryptedDataEl *etree.Element) ([]*etree.Element, error) {
	siblingEls, err := xmlutil.FindChildren(encryptedEl, xmlencNamespace, "EncryptedKey")
	if err != nil {
		return nil, err
	}

	referenced := make(map[string]bool)

	for _, retrievalMethodEl := range encryptedDataEl.FindElements("./KeyInfo/RetrievalMethod") {
		fragment, ok := strings.CutPrefix(retrievalMethodEl.SelectAttrValue("URI", ""), "#")
		if !ok {
			continue
		}

		// The fragment of a URI may have escaped characters, which the Id doesn't (RFC 3986 §2.1).
		if id, err := url.PathUnescape(fragment); err == nil && id != "" {
			referenced[id] = true
		}
	}

	isReferenced := func(el *etree.Element) bool { return referenced[el.SelectAttrValue("Id", "")] }
	if slices.ContainsFunc(siblingEls, isReferenced) {
		siblingEls = slices.DeleteFunc(siblingEls, func(el *etree.Element) bool { return !isReferenced(el) })
	}

	encryptedKeyEls := slices.Concat(encryptedDataEl.FindElements("./KeyInfo/EncryptedKey"), siblingEls)

	rank := func(encryptedKeyEl *etree.Element) int {
		switch encryptedKeyEl.SelectAttrValue("Recipient", "") {
		case "":
			return 1
		case d.Recipient:
			return 0
		default:
			return 2
		}
	}

	slices.SortStableFunc(encryptedKeyEls, func(a, b *etree.Element) int { return rank(a) - rank(b) })

	// ASVS v5.0.0-15.2.2: functionality that costs much has to be protected against overuse, so the number of private
	// key operations is bounded.
	if len(encryptedKeyEls) > maxEncryptedKeys {
		encryptedKeyEls = encryptedKeyEls[:maxEncryptedKeys]
	}

	return encryptedKeyEls, nil
}

// decryptKey returns the content encryption key of the first of encryptedKeyEls that this entity can decrypt, as
// errata E43 recommends, or the error of the first one.
func (d ElementDecrypter) decryptKey(encryptedKeyEls []*etree.Element) ([]byte, error) {
	var firstErr error

	for _, encryptedKeyEl := range encryptedKeyEls {
		key, err := d.decryptOneKey(encryptedKeyEl)
		if err == nil {
			return key, nil
		}

		if firstErr == nil {
			firstErr = err
		}
	}

	return nil, firstErr
}

// decryptOneKey returns the content encryption key that encryptedKeyEl wraps, decrypted with the first of the
// candidate keys of this entity which can, or the error of the first one.
//
// Every candidate is used, also after one has decrypted the key. The number of private key operations then only
// depends on the keys of this entity and on the KeyInfo, which the sender wrote in the clear, and never on which
// key decrypts or on whether one does. The time that an answer takes would otherwise tell a requester so, which is
// more than errata E93 lets it learn about a ciphertext it may not have made.
//
// ASVS v5.0.0-11.2.4: a cryptographic operation must not return early in a way that leaks information, so every
// candidate key is tried whether or not one has succeeded.
func (d ElementDecrypter) decryptOneKey(encryptedKeyEl *etree.Element) ([]byte, error) {
	if d.Policy != nil {
		if err := d.Policy.acceptsKeyTransport(encryptedKeyEl); err != nil {
			return nil, err
		}
	}

	pkcs1v15 := isPKCS1v15(encryptedKeyEl)
	if pkcs1v15 && d.Uncovered {
		return nil, errors.New("the EncryptedKey is transported with RSA PKCS #1 v1.5, and is not covered by a verified signature")
	}

	// xmlenc has no decrypter registered for it, so that nothing else decrypts with it because this service provider
	// does.
	decrypt := xmlenc.Decrypt
	if pkcs1v15 && d.Policy != nil {
		decrypt = xmlenc.PKCS1v15().Decrypt
	}

	if len(d.Keys) == 0 {
		return nil, errors.New("there is no private key to decrypt with")
	}

	candidates := d.candidateKeys(encryptedKeyEl)
	if len(candidates) == 0 {
		return nil, errors.New("there is no private key of the type that the EncryptedKey is for")
	}

	var (
		decrypted []byte
		firstErr  error
	)

	for _, candidate := range candidates {
		key, err := decrypt(candidate.Key, encryptedKeyEl)

		switch {
		case err != nil && firstErr == nil:
			firstErr = err
		case err == nil && decrypted == nil:
			decrypted = key
		}
	}

	if decrypted == nil {
		return nil, firstErr
	}

	return decrypted, nil
}

// isPKCS1v15 returns whether the key of encryptedKeyEl is transported with RSA PKCS #1 v1.5.
func isPKCS1v15(encryptedKeyEl *etree.Element) bool {
	methodEl := encryptedKeyEl.FindElement("./EncryptionMethod")

	return methodEl != nil && methodEl.SelectAttrValue("Algorithm", "") == algorithmRSAPKCS1v15
}

// candidateKeys returns the keys of this entity to decrypt encryptedKeyEl with: those of the type it is for, an
// elliptic curve key when it has an AgreementMethod and an RSA key otherwise, and of those the ones whose
// certificate its KeyInfo identifies, or the RecipientKeyInfo of its AgreementMethod, or all of them if it
// identifies none. The KeyInfo is a hint, which the Metadata Interoperability Profile §2.5.1 says of every form but
// the key itself, so several keys may be identified, such as by a name that the certificates of one entity share.
// A hint for a key that this entity doesn't hold rules nothing out, except that xmlenc refuses to decrypt with an
// RSA key which is not that of an X509Certificate.
func (d ElementDecrypter) candidateKeys(encryptedKeyEl *etree.Element) []DecryptionKey {
	agreementEl := encryptedKeyEl.FindElement("./KeyInfo/AgreementMethod")

	keys := slices.DeleteFunc(slices.Clone(d.Keys), func(k DecryptionKey) bool { return k.AgreesKeys() != (agreementEl != nil) })
	if len(keys) < 2 {
		return keys
	}

	keyInfoEl, err := FindChild(encryptedKeyEl, xmlutil.XMLDSigNamespace, "KeyInfo")
	if agreementEl != nil {
		keyInfoEl, err = FindChild(agreementEl, xmlencNamespace, "RecipientKeyInfo")
	}

	if err != nil || keyInfoEl == nil {
		return keys
	}

	var identified []DecryptionKey

	for _, key := range keys {
		if key.Certificate != nil && keyInfoIdentifies(keyInfoEl, key.Certificate) {
			identified = append(identified, key)
		}
	}

	if len(identified) == 0 {
		return keys
	}

	return identified
}

// keyInfoIdentifies returns whether a child of keyInfoEl identifies cert (XML Signature §4.4): a KeyName which is
// its subject or the common name of its subject, the RSAKeyValue of its key, or in an X509Data the certificate,
// its subject key identifier, its subject or its digest. An X509IssuerSerial is not compared, as the forms in
// which a distinguished name can be written differ.
func keyInfoIdentifies(keyInfoEl *etree.Element, cert *x509.Certificate) bool {
	for _, el := range keyInfoEl.ChildElements() {
		if el.NamespaceURI() != xmlutil.XMLDSigNamespace {
			continue
		}

		switch el.Tag {
		case "KeyName":
			if name := strings.TrimSpace(el.Text()); name != "" && (name == cert.Subject.String() || name == cert.Subject.CommonName) {
				return true
			}
		case "KeyValue":
			if rsaKeyValueIs(el, cert) {
				return true
			}
		case "X509Data":
			if slices.ContainsFunc(el.ChildElements(), func(child *etree.Element) bool { return x509DataIdentifies(child, cert) }) {
				return true
			}
		}
	}

	return false
}

// x509DataIdentifies returns whether el, a child of an X509Data, identifies cert.
func x509DataIdentifies(el *etree.Element, cert *x509.Certificate) bool {
	text := strings.TrimSpace(el.Text())

	switch {
	case el.NamespaceURI() == xmlutil.XMLDSigNamespace && el.Tag == "X509Certificate":
		return base64Equal(text, cert.Raw)
	case el.NamespaceURI() == xmlutil.XMLDSigNamespace && el.Tag == "X509SKI":
		return base64Equal(text, cert.SubjectKeyId)
	case el.NamespaceURI() == xmlutil.XMLDSigNamespace && el.Tag == "X509SubjectName":
		return text != "" && text == cert.Subject.String()
	case el.NamespaceURI() == xmldsig11Namespace && el.Tag == "X509Digest":
		hash, ok := x509DigestHashes[el.SelectAttrValue("Algorithm", "")]
		if !ok || !hash.Available() {
			return false
		}

		digest := hash.New()
		digest.Write(cert.Raw)

		return base64Equal(text, digest.Sum(nil))
	}

	return false
}

// rsaKeyValueIs returns whether keyValueEl, a KeyValue, holds the RSA key of cert (XML Signature §4.4.2.2).
func rsaKeyValueIs(keyValueEl *etree.Element, cert *x509.Certificate) bool {
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return false
	}

	rsaKeyValueEl, err := FindChild(keyValueEl, xmlutil.XMLDSigNamespace, "RSAKeyValue")
	if err != nil || rsaKeyValueEl == nil {
		return false
	}

	modulusEl, err := FindChild(rsaKeyValueEl, xmlutil.XMLDSigNamespace, "Modulus")
	if err != nil || modulusEl == nil {
		return false
	}

	exponentEl, err := FindChild(rsaKeyValueEl, xmlutil.XMLDSigNamespace, "Exponent")
	if err != nil || exponentEl == nil {
		return false
	}

	return base64Equal(modulusEl.Text(), public.N.Bytes()) && base64Equal(exponentEl.Text(), big.NewInt(int64(public.E)).Bytes())
}

// base64Equal returns whether text is the base64 encoding of value, which is not empty. Whitespace in the text
// is ignored, as the encoding of a long value is wrapped.
func base64Equal(text string, value []byte) bool {
	if len(value) == 0 {
		return false
	}

	decoded, err := base64binary.Decode(text)

	return err == nil && bytes.Equal(decoded, value)
}

// DecryptElement returns the element that encryptedEl holds, which must be the SAML assertion element named tag.
// The plaintext stands alone, so it must declare the namespace itself.
func (d ElementDecrypter) DecryptElement(encryptedEl *etree.Element, tag string) (*etree.Element, error) {
	el, err := d.Decrypt(encryptedEl)
	if err != nil {
		return nil, err
	}

	if el.Tag != tag || el.NamespaceURI() != xmlutil.SAMLAssertionNamespace {
		return nil, plaintextError(encryptedEl, fmt.Errorf("the %s holds a %s element, not a %s of the SAML assertion namespace", encryptedEl.Tag, el.Tag, tag))
	}

	return el, nil
}

// DecryptNameID returns the NameID that the EncryptedID element holds (SAMLCore §2.2.4). An EncryptedID which
// holds an Assertion or an element derived from BaseID isn't supported. The NameID has the Format of the
// identifier that was encrypted, as the encrypted format is only a request (SAMLCore §3.4.1.1, errata E6).
func (d ElementDecrypter) DecryptNameID(encryptedIDEl *etree.Element) (*saml.NameID, error) {
	el, err := d.DecryptElement(encryptedIDEl, "NameID")
	if err != nil {
		return nil, err
	}

	var nameID saml.NameID
	if err = UnmarshalElement(el, &nameID); err != nil {
		return nil, plaintextError(encryptedIDEl, err)
	}

	if nameID.Value == "" {
		return nil, plaintextError(encryptedIDEl, errors.New("the EncryptedID holds a NameID with no value"))
	}

	if nameID.Format == string(saml.EncryptedNameIDFormat) {
		return nil, plaintextError(encryptedIDEl, errors.New("the EncryptedID holds a NameID of the encrypted format, which is not a format of an identifier"))
	}

	return &nameID, nil
}

// acceptsContentEncryption returns an error unless the policy allows the block cipher of encryptedDataEl.
//
// ASVS v5.0.0-11.3.2: only approved ciphers are to be used, so one that the policy doesn't list is refused before
// anything is decrypted. See contentEncryptionCiphers for what it lists by default.
func (policy *EncryptionPolicy) acceptsContentEncryption(encryptedDataEl *etree.Element) error {
	algorithm := ""
	if methodEl := encryptedDataEl.FindElement("./EncryptionMethod"); methodEl != nil {
		algorithm = methodEl.SelectAttrValue("Algorithm", "")
	}

	if !slices.ContainsFunc(policy.content, func(c xmlenc.BlockCipher) bool { return c.Algorithm() == algorithm }) {
		return fmt.Errorf("the content encryption algorithm %q is not allowed", algorithm)
	}

	return nil
}

// acceptsKeyTransport returns an error unless the policy allows the key transport algorithm of encryptedKeyEl
// with its digest and mask generation function. Those it doesn't name are SHA-1 and MGF1 with SHA-1 (XML
// Encryption §5.4.2 and XML Encryption 1.1 §5.5.2). A key that is wrapped with a key agreed by ECDH-ES is
// accepted as acceptsKeyAgreement says.
//
// ASVS v5.0.0-11.3.1: weak padding such as PKCS#1 v1.5 must not be used, so a key transport that the policy doesn't
// list is refused before any key is used.
func (policy *EncryptionPolicy) acceptsKeyTransport(encryptedKeyEl *etree.Element) error {
	methodEl := encryptedKeyEl.FindElement("./EncryptionMethod")
	if methodEl == nil {
		return errors.New("the EncryptedKey has no EncryptionMethod")
	}

	algorithm := methodEl.SelectAttrValue("Algorithm", "")

	if slices.Contains(keyWrapIdentifiers, algorithm) {
		return policy.acceptsKeyAgreement(encryptedKeyEl, algorithm)
	}

	if !slices.Contains(policy.keyTransports, algorithm) {
		return fmt.Errorf("the key transport algorithm %q is not allowed", algorithm)
	}

	// RSA PKCS #1 v1.5 has no digest (XML Encryption §5.4.1).
	if algorithm == algorithmRSAPKCS1v15 {
		return nil
	}

	digest := keyTransportDigests[0].method.Algorithm()
	if digestEl := methodEl.FindElement("./DigestMethod"); digestEl != nil {
		digest = digestEl.SelectAttrValue("Algorithm", "")
	}

	if _, ok := lookupKeyTransportDigest(policy.digests, digest); !ok {
		return fmt.Errorf("the key transport digest %q is not allowed", digest)
	}

	// XML Encryption §5.4.2 fixes the mask generation function of RSA-OAEP-MGF1P.
	if algorithm != AlgorithmRSAOAEP2009 {
		return nil
	}

	mgf := keyTransportDigests[0].mgf
	if mgfEl := methodEl.FindElement("./MGF"); mgfEl != nil {
		mgf = mgfEl.SelectAttrValue("Algorithm", "")
	}

	if !slices.ContainsFunc(policy.digests, func(d keyTransportDigest) bool { return d.mgf == mgf }) {
		return fmt.Errorf("the mask generation function %q is not allowed", mgf)
	}

	return nil
}

// acceptsKeyAgreement returns an error unless encryptedKeyEl wraps its key with keyWrap, which the policy allows,
// under a key that its AgreementMethod agrees by ECDH-ES with ConcatKDF and a digest of keyAgreementDigests. A
// key that is wrapped under one which this entity would have to hold already isn't supported.
//
// ASVS v5.0.0-11.6.2, v5.0.0-11.4.1: a key exchange has to use approved algorithms, so it has to be ECDH-ES and derive
// the key with a hash of the SHA-2 family.
func (policy *EncryptionPolicy) acceptsKeyAgreement(encryptedKeyEl *etree.Element, keyWrap string) error {
	if !slices.ContainsFunc(policy.KeyWraps, func(w xmlenc.KeyWrap) bool { return w.Algorithm() == keyWrap }) {
		return fmt.Errorf("the key wrap algorithm %q is not allowed", keyWrap)
	}

	agreementEl := encryptedKeyEl.FindElement("./KeyInfo/AgreementMethod")
	if agreementEl == nil {
		return errors.New("the EncryptedKey is wrapped with a key that is not agreed with this entity")
	}

	if algorithm := agreementEl.SelectAttrValue("Algorithm", ""); algorithm != algorithmECDHES {
		return fmt.Errorf("the key agreement algorithm %q is not allowed", algorithm)
	}

	derivationEl := agreementEl.FindElement("./KeyDerivationMethod")
	if derivationEl == nil || derivationEl.SelectAttrValue("Algorithm", "") != "http://www.w3.org/2009/xmlenc11#ConcatKDF" {
		return errors.New("the key agreement does not derive its key with ConcatKDF")
	}

	digest := ""
	if digestEl := derivationEl.FindElement("./ConcatKDFParams/DigestMethod"); digestEl != nil {
		digest = digestEl.SelectAttrValue("Algorithm", "")
	}

	if !slices.Contains(keyAgreementDigests, digest) {
		return fmt.Errorf("the key derivation digest %q is not allowed", digest)
	}

	return nil
}

// Encrypter returns the encrypter for the key whose KeyDescriptor lists methods, negotiated as the Metadata Profile for
// Algorithm Support §2.5 requires. See samlidp.AuthnRequest.assertionEncrypter.
func (policy *EncryptionPolicy) Encrypter(methods []saml.EncryptionMethod) (xmlenc.RSA, error) {
	content, err := policy.contentEncryption(methods)
	if err != nil {
		return xmlenc.RSA{}, err
	}

	encrypter, err := policy.keyTransport(methods)
	if err != nil {
		return xmlenc.RSA{}, err
	}

	encrypter.BlockCipher = content

	return encrypter, nil
}
