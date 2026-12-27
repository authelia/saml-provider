// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/sigverify"
)

// AssertedSession returns session with the class, declaration reference and authorities that authn, the AuthnContext of
// an AuthnStatement, asserts in place of its own. It returns an error if authn has neither reference: the default class
// belongs to sessions, not statements, so a blank reference is absent.
func AssertedSession(session saml.Session, authn saml.AuthnContext) (*saml.Session, error) {
	session.AuthnContextClassRef, session.AuthnContextDeclRef = "", ""
	session.AuthenticatingAuthorities = slices.Clone(authn.AuthenticatingAuthorities)

	if authn.AuthnContextClassRef != nil && strings.TrimSpace(authn.AuthnContextClassRef.Value) != "" {
		session.AuthnContextClassRef = authn.AuthnContextClassRef.Value
	}

	if authn.AuthnContextDeclRef != nil && strings.TrimSpace(authn.AuthnContextDeclRef.Value) != "" {
		session.AuthnContextDeclRef = authn.AuthnContextDeclRef.Value
	}

	if session.AuthnContextClassRef == "" && session.AuthnContextDeclRef == "" {
		return nil, errors.New("an AuthnStatement has neither an AuthnContextClassRef nor an AuthnContextDeclRef")
	}

	return &session, nil
}

// EndpointScheme returns the lower case scheme of location if it is an absolute URL with a host, or
// otherwise the empty string. The scheme is case-insensitive, RFC 3986 §3.1.
func EndpointScheme(location string) string {
	u, err := url.Parse(location)
	if err != nil || u.Opaque != "" || u.Hostname() == "" {
		return ""
	}

	return strings.ToLower(u.Scheme)
}

// IsSecureEndpointLocation returns true if location is an absolute https URL, or an http URL whose
// host is loopback. Browsers treat both as secure contexts, W3C Secure Contexts §3.2, and so does
// this identity provider.
//
// ASVS v5.0.0-12.2.1, v5.0.0-12.3.1, v5.0.0-1.2.2: connections have to use TLS, and only safe URL schemes may be used.
// Only https is accepted, or http to the same host, which leaves no network to protect.
func IsSecureEndpointLocation(location string) bool {
	switch EndpointScheme(location) {
	case "https":
		return true
	case "http":
		u, _ := url.Parse(location)
		return isLoopbackHost(u.Hostname())
	default:
		return false
	}
}

// isLoopbackHost returns true if host is localhost or a name within it, RFC 6761 §6.3, or a loopback
// IP address, which includes an IPv4 loopback address mapped to IPv6.
func isLoopbackHost(host string) bool {
	host = strings.ToLower(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}

	addr, err := netip.ParseAddr(host)

	return err == nil && addr.Unmap().IsLoopback()
}

// ReadRedirectRequest returns the decoded request and the RelayState from the query string of the
// HTTP-Redirect binding, and the query string itself if it carries a signature.
func ReadRedirectRequest(rawQuery string) (buf []byte, relayState, signedQuery string, err error) {
	return ReadRedirectMessage(rawQuery, "SAMLRequest")
}

// ReadRedirectMessage returns the decoded message of the parameter and the RelayState from the query string of the
// HTTP-Redirect binding, and the query string itself if it carries a signature.
//
// ASVS v5.0.0-1.1.1: input has to be decoded once, and before it is checked. The parameter is unescaped, decoded and
// inflated once, in that order, and what results is what is parsed.
//
// ASVS v5.0.0-15.2.2: what an anonymous client can make the provider inflate and parse has to be bounded.
func ReadRedirectMessage(rawQuery, parameter string) (buf []byte, relayState, signedQuery string, err error) {
	// The parameters are split as sigverify.VerifyRedirect splits them, so that what is used is what is signed.
	// url.ParseQuery drops a pair with a semicolon, which a URL may have unencoded, and with it a RelayState that must
	// be returned exactly (SAMLBind §3.1.1).
	parameters, err := sigverify.RedirectParameters(rawQuery)
	if err != nil {
		return nil, "", "", err
	}

	encodedRequest, err := url.QueryUnescape(parameters[parameter])
	if err != nil {
		return nil, "", "", fmt.Errorf("malformed %s parameter", parameter)
	}

	if relayState, err = url.QueryUnescape(parameters["RelayState"]); err != nil {
		return nil, "", "", errors.New("malformed RelayState parameter")
	}

	compressedRequest, err := base64.StdEncoding.DecodeString(encodedRequest)
	if err != nil {
		return nil, "", "", fmt.Errorf("cannot decode request: %s", err)
	}
	// Read one byte past the limit so that an oversized request can be told apart from one
	// that is exactly at the limit, without inflating any more of it.
	buf, err = io.ReadAll(io.LimitReader(NewSaferFlateReader(bytes.NewReader(compressedRequest)), MaxAuthnRequestSize+1))
	if err != nil {
		return nil, "", "", fmt.Errorf("cannot decompress request: %s", err)
	}

	if err := CheckAuthnRequestSize(buf); err != nil {
		return nil, "", "", err
	}

	_, hasSignature := parameters["Signature"]
	if _, hasSigAlg := parameters["SigAlg"]; hasSignature || hasSigAlg {
		signedQuery = rawQuery
	}

	return buf, relayState, signedQuery, nil
}

// CheckAuthnRequestSize returns an error if the decoded request is larger than maxAuthnRequestSize.
func CheckAuthnRequestSize(buf []byte) error {
	if len(buf) > MaxAuthnRequestSize {
		return fmt.Errorf("request exceeds the limit of %d bytes", MaxAuthnRequestSize)
	}

	return nil
}

// IsValidAuthnRequestID returns true if id is non-empty, no longer than maxAuthnRequestIDLength,
// and contains only ASCII letters, digits, '_', '-' and '.'. The value is copied into the signed
// response, where anything that an XML parser or Unicode normalization might alter could break the
// signature.
//
// Unlike xs:ID this does not restrict the first character, because some service providers send IDs
// which begin with a digit, such as a bare UUID.
//
// ASVS v5.0.0-2.2.1: input has to be validated against an allowlist of characters and a range of lengths, here before
// it is copied into a signed response.
func IsValidAuthnRequestID(id string) bool {
	if id == "" || len(id) > MaxAuthnRequestIDLength {
		return false
	}

	return !strings.ContainsFunc(id, func(r rune) bool {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			return false
		default:
			return true
		}
	})
}

// EncryptAssertion returns the EncryptedAssertion element of the signed assertion. SAMLCore §6.2: a signed
// assertion is signed first, and then encrypted.
func (e *ElementEncrypter) EncryptAssertion(signedAssertionEl *etree.Element) (*etree.Element, error) {
	plain := &ElementEncrypter{Certificate: e.Certificate, PublicKey: e.PublicKey, Encrypter: e.Encrypter}

	encryptedAssertionEl, err := plain.Encrypt("EncryptedAssertion", signedAssertionEl)
	if err != nil {
		return nil, err
	}

	// The Response that holds the EncryptedAssertion declares the prefix.
	encryptedAssertionEl.RemoveAttr("xmlns:saml")

	return encryptedAssertionEl, nil
}

// SetNoCacheHeaders stops a browser or proxy keeping a page which carries a SAML message, as
// SAMLBind §3.5.5.1 and §3.4.5.1 ask.
//
// ASVS v5.0.0-14.3.2: a browser must not cache sensitive data, so the response has a Cache-Control of no-store.
func SetNoCacheHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Pragma", "no-cache")
}

// HasKeyUsageExtension returns true if the certificate has a KeyUsage extension, which can't be told
// from a KeyUsage field with no bits set.
func HasKeyUsageExtension(cert *x509.Certificate) bool {
	return slices.ContainsFunc(cert.Extensions, func(ext pkix.Extension) bool { return ext.Id.Equal(oidExtensionKeyUsage) })
}

// FirstCertificateData returns the base64 data of the first certificate in the key descriptor which is not
// empty, with the whitespace that may wrap it removed, or an empty string if there is none. An X509Certificate
// that is empty and one that only holds whitespace are the same: neither holds a certificate.
func FirstCertificateData(keyDescriptor saml.KeyDescriptor) string {
	for _, certificate := range keyDescriptor.KeyInfo.X509Data.X509Certificates {
		if data := base64binary.RemoveWhiteSpace(certificate.Data); data != "" {
			return data
		}
	}

	return ""
}
