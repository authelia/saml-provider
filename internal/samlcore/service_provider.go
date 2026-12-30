// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"compress/flate"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/rsakey"
	"authelia.com/provider/saml/internal/xmlutil"
)

// RedirectURLWithContext returns a URL for the HTTP-Redirect binding which delivers the message, signed in
// the query with signingContext unless it is nil.
func RedirectURLWithContext(destination, parameter string, message *etree.Element, relayState string, signingContext *dsig.SigningContext) (*url.URL, error) {
	if err := CheckXMLCharacters(message); err != nil {
		return nil, err
	}

	var encoded strings.Builder

	base64Writer := base64.NewEncoder(base64.StdEncoding, &encoded)
	compressedWriter, _ := flate.NewWriter(base64Writer, 9)
	doc := etreeutils.NewDocumentWithRoot(message)

	if _, err := doc.WriteTo(compressedWriter); err != nil {
		return nil, err
	}

	if err := compressedWriter.Close(); err != nil {
		return nil, err
	}

	if err := base64Writer.Close(); err != nil {
		return nil, err
	}

	rv, err := url.Parse(destination)
	if err != nil {
		return nil, err
	}

	// We can't depend on Query().set() as order matters for signing. SAMLBind §3.4.4.1 signs only
	// these parameters, not any others that are already in the URL.
	query := parameter + "=" + url.QueryEscape(encoded.String())
	if relayState != "" {
		query += "&RelayState=" + url.QueryEscape(relayState)
	}

	if signingContext != nil {
		query += "&SigAlg=" + url.QueryEscape(signingContext.GetSignatureMethodIdentifier())

		sig, err := signingContext.SignString(query)
		if err != nil {
			return nil, err
		}

		query += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	}

	if rv.RawQuery != "" {
		query = rv.RawQuery + "&" + query
	}

	rv.RawQuery = query

	return rv, nil
}

// SigningCertsOf returns the certificates of keyDescriptors that are for signing or for any use, which may be none.
func SigningCertsOf(keyDescriptors []saml.KeyDescriptor) ([]*x509.Certificate, error) {
	var certStrs []string

	for _, keyDescriptor := range keyDescriptors {
		switch keyDescriptor.Use {
		case "", "signing":
			for _, certificate := range keyDescriptor.KeyInfo.X509Data.X509Certificates {
				certStrs = append(certStrs, certificate.Data)
			}
		}
	}

	certs := make([]*x509.Certificate, len(certStrs))

	// cleanup whitespace.
	regex := regexp.MustCompile(`\s+`)
	for i, certStr := range certStrs {
		certStr = regex.ReplaceAllString(certStr, "")

		certBytes, err := base64.StdEncoding.DecodeString(certStr)
		if err != nil {
			return nil, fmt.Errorf("cannot parse certificate: %s", err)
		}

		parsedCert, err := x509.ParseCertificate(certBytes)
		if err != nil {
			return nil, err
		}

		if err = rsakey.Check(parsedCert.PublicKey); err != nil {
			return nil, fmt.Errorf("cannot use certificate: %w", err)
		}

		certs[i] = parsedCert
	}

	return certs, nil
}

// ParseCert returns the certificate that the base64 of an X509Certificate element of metadata holds.
func ParseCert(x509Data string) (*x509.Certificate, error) {
	certBytes, err := base64binary.Decode(x509Data)
	if err != nil {
		return nil, fmt.Errorf("parse cert, cannot base64 decode cert string: %w", err)
	}

	parsedCert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, fmt.Errorf("parse cert, cannot parse certificate: %w", err)
	}

	if err = rsakey.Check(parsedCert.PublicKey); err != nil {
		return nil, fmt.Errorf("parse cert, cannot use certificate: %w", err)
	}

	return parsedCert, nil
}

// RootElement parses buf, which xmlrv must have validated, and returns its root element. The parser and xmlrv both
// accept a document that has none, such as an empty one or only a comment, which is refused here.
func RootElement(buf []byte) (*etree.Element, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(buf); err != nil {
		return nil, err
	}

	if doc.Root() == nil {
		return nil, errors.New("invalid xml: no root")
	}

	return doc.Root(), nil
}

// PartialLogout returns ErrPartialLogout if resp, which is valid, says that another session participant may still be
// logged in (SAMLCore §3.7.3.2), and otherwise nil.
func PartialLogout(resp *saml.LogoutResponse) error {
	if code := resp.Status.StatusCode.StatusCode; code != nil && code.Value == saml.StatusPartialLogout {
		return saml.ErrPartialLogout
	}

	return nil
}

// FirstSet returns a, or b if a is empty.
func FirstSet(a, b string) string {
	if a == "" {
		return b
	}

	return a
}

// FindChild finds the specified child element. Returns (nil, nil) of the element doesn't exist.
func FindChild(parentEl *etree.Element, childNS string, childTag string) (*etree.Element, error) {
	children, err := xmlutil.FindChildren(parentEl, childNS, childTag)
	if err != nil {
		return nil, err
	}

	switch len(children) {
	case 0:
		return nil, nil
	case 1:
		return children[0], nil
	default:
		return nil, fmt.Errorf("expected at most one %s:%s element", childNS, childTag)
	}
}

// ElementToBytes returns el serialized with the namespaces that it uses from its parents declared on it, so that it
// stands alone.
func ElementToBytes(el *etree.Element) ([]byte, error) {
	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}

	if ctx, err = ctx.SubContext(el); err != nil {
		return nil, err
	}

	doc := etreeutils.NewDocumentWithRoot(el.Copy())

	// Only what's in scope at el is copied, for the prefixes that el and its descendants use. A
	// declaration elsewhere in the document, or below el, must not change the namespace of anything
	// else. Those below el stay with their descendants, so a prefix may not be in scope here.
	for _, prefix := range prefixesUsed(el) {
		uri, err := ctx.LookupPrefix(prefix)

		if _, undeclared := errors.AsType[etreeutils.ErrUndeclaredNSPrefix](err); undeclared {
			continue
		}

		if err != nil {
			return nil, err
		}

		key := "xmlns:" + prefix
		if prefix == "" {
			// A context with no default namespace reports the XML namespace for this prefix.
			if uri == etreeutils.XMLNamespace {
				continue
			}

			key = "xmlns"
		}

		if doc.Root().SelectAttr(key) == nil {
			doc.Root().CreateAttr(key, uri)
		}
	}

	return doc.WriteToBytes()
}

// prefixesUsed returns each namespace prefix that el and its descendants use for an element or an attribute, once. It is
// empty for an element without one. An attribute without a prefix is in no namespace, so it uses none.
func prefixesUsed(el *etree.Element) []string {
	var prefixes []string

	seen := map[string]struct{}{"xml": {}, "xmlns": {}}

	use := func(prefix string) {
		if _, ok := seen[prefix]; !ok {
			seen[prefix] = struct{}{}
			prefixes = append(prefixes, prefix)
		}
	}

	for _, used := range append([]*etree.Element{el}, el.FindElements(".//*")...) {
		use(used.Space)

		for _, attr := range used.Attr {
			if attr.Space != "" {
				use(attr.Space)
			}
		}
	}

	return prefixes
}

// UnmarshalElement serializes el into v by serializing el and then parsing it with [xml.Unmarshal].
func UnmarshalElement(el *etree.Element, v any) error {
	buf, err := ElementToBytes(el)
	if err != nil {
		return err
	}

	// This has to follow elementToBytes, which adds declarations to the root of the subtree.
	doc := etreeutils.NewDocument()
	if err := doc.ReadFromBytes(buf); err != nil {
		return err
	}

	removeForeignAttributes(doc.Root())
	doc.SetRoot(removeUnusedNamespaceDeclarations(doc.Root()))

	if buf, err = doc.WriteToBytes(); err != nil {
		return err
	}

	return xml.Unmarshal(buf, v)
}

// UnmarshalMessage parses buf, which xmlrv must have validated, into v as UnmarshalElement does.
func UnmarshalMessage(buf []byte, v any) error {
	root, err := RootElement(buf)
	if err != nil {
		return err
	}

	return UnmarshalElement(root, v)
}

// removeForeignAttributes removes the attributes in a namespace from the elements of SAML in el, as those of SAML are in
// none (Namespaces in XML §6.2), but encoding/xml sets a field whose tag has no namespace from an attribute of that local
// name in any. It leaves those of XML Schema, such as xsi:type, those of a saml:Attribute, which SAMLCore §2.7.3.1 allows
// and which reads them itself, and what an Extensions or a StatusDetail holds, which is kept as it is.
func removeForeignAttributes(el *etree.Element) {
	namespace := el.NamespaceURI()

	switch {
	case namespace == xmlutil.SAMLProtocolNamespace && (el.Tag == "Extensions" || el.Tag == "StatusDetail"):
		return
	case namespace == xmlutil.SAMLAssertionNamespace && el.Tag == "Attribute":
	case namespace == xmlutil.SAMLProtocolNamespace, namespace == xmlutil.SAMLAssertionNamespace:
		el.Attr = slices.DeleteFunc(el.Attr, func(attr etree.Attr) bool {
			return attr.Space != "" && attr.Space != "xmlns" && attr.NamespaceURI() != xmlutil.XSINamespace
		})
	}

	for _, child := range el.ChildElements() {
		removeForeignAttributes(child)
	}
}

// removeUnusedNamespaceDeclarations returns a copy of el without the namespace declarations that its
// elements and attributes don't use.
//
// Exclusive canonicalization omits these, so a signature doesn't cover them. They must be removed
// before using encoding/xml, which also matches a struct's attributes against xmlns:name.
func removeUnusedNamespaceDeclarations(el *etree.Element) *etree.Element {
	stripped := el.Copy()
	stripUnusedNamespaceDeclarations(stripped)

	return stripped
}

// stripUnusedNamespaceDeclarations modifies el, and returns the prefixes that it uses but doesn't declare.
func stripUnusedNamespaceDeclarations(el *etree.Element) map[string]struct{} {
	used := map[string]struct{}{}
	if el.Space != "" {
		used[el.Space] = struct{}{}
	}

	for _, attr := range el.Attr {
		if attr.Space != "" && attr.Space != "xmlns" {
			used[attr.Space] = struct{}{}
		}
	}

	for _, child := range el.ChildElements() {
		// An enveloped signature doesn't cover itself, so using a prefix in there doesn't bring a
		// declaration of it under the signature. This has to be checked first, while child can still
		// resolve its namespace.
		signature := child.Tag == "Signature" && child.NamespaceURI() == dsig.Namespace
		childUsed := stripUnusedNamespaceDeclarations(child)

		if signature {
			continue
		}

		for prefix := range childUsed {
			used[prefix] = struct{}{}
		}
	}

	declared := make([]etree.Attr, 0, len(el.Attr))

	declared = append(declared, el.Attr...)
	for _, attr := range declared {
		if attr.Space != "xmlns" {
			continue
		}

		if _, ok := used[attr.Key]; ok {
			delete(used, attr.Key)
		} else {
			el.RemoveAttr(attr.FullKey())
		}
	}

	return used
}

// ElementToString returns what ElementToBytes does as a string, and the empty string if it fails.
func ElementToString(el *etree.Element) string {
	buf, err := ElementToBytes(el)
	if err != nil {
		return ""
	}

	return string(buf)
}
