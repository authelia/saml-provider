package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/xmlrv"
)

// NameIDFormat is the format of the id.
type NameIDFormat string

// Element returns an XML element representation of n.
func (n NameIDFormat) Element() *etree.Element {
	el := etree.NewElement("")
	el.SetText(string(n))

	return el
}

// Name ID formats.
const (
	UnspecifiedNameIDFormat  NameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
	TransientNameIDFormat    NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	EmailAddressNameIDFormat NameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	PersistentNameIDFormat   NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	EntityNameIDFormat       NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
)

// ValidationContext is the signature validation context given to a SignatureVerifier. It is exported
// so that SignatureVerifier can be implemented outside of this module.
type ValidationContext = dsig.ValidationContext

// SignatureVerifier verifies a signature
//
// Can be implemented in order to override ServiceProvider's default
// way of verifying signatures.
type SignatureVerifier interface {
	VerifySignature(validationContext *ValidationContext, el *etree.Element) error
}

// ServiceProvider implements SAML Service provider.
//
// In SAML, service providers delegate responsibility for identifying
// clients to an identity provider. If you are writing an application
// that uses passwords (or whatever) stored somewhere else, then you
// are service provider.
//
// See the example directory for an example of a web application using
// the service provider interface.
type ServiceProvider struct {
	// Entity ID is optional - if not specified then MetadataURL will be used.
	EntityID string

	// Key is private key we use to sign requests. Its public key must be either
	// an *rsa.PublicKey or an *ecdsa.PublicKey.
	Key crypto.Signer

	// Certificate is the public part of Key. Encrypted assertions are only
	// advertised for an RSA certificate.
	Certificate   *x509.Certificate
	Intermediates []*x509.Certificate

	// HTTPClient to use during SAML artifact resolution. It should have a timeout, as the default of
	// 30 seconds only applies when this is not set. Its CheckRedirect is not used because redirects
	// are not followed.
	HTTPClient *http.Client

	// MetadataURL is the full URL to the metadata endpoint on this host,
	// i.e. https://example.com/saml/metadata
	MetadataURL url.URL

	// AcsURL is the full URL to the SAML Assertion Customer Service endpoint
	// on this host, i.e. https://example.com/saml/acs
	AcsURL url.URL

	// SloURL is the full URL to the SAML Single Logout endpoint on this host.
	// i.e. https://example.com/saml/slo
	SloURL url.URL

	// IDPMetadata is the metadata from the identity provider.
	IDPMetadata *EntityDescriptor

	// IDPCertificateFingerprint is fingerprint of the idp public certificate. If this field is specified,
	// IDPCertificateFingerprintAlgorithm must also be specified, and IDPCertificate must not be specified.
	IDPCertificateFingerprint *string
	// IDPCertificateFingerprintAlgorithm is fingerprint algorithm used to obtain fingerprint of the idp public
	// certificate.
	// If this field is specified, IDPCertificateFingerprint must also be specified, and IDPCertificate must not be specified.
	IDPCertificateFingerprintAlgorithm *string

	// IDPCertificate to use as idp public certificate. If this field is specified, IDPCertificateFingerprint and
	// IDPCertificateFingerprintAlgorithm must not be specified.
	IDPCertificate *string

	// AuthnNameIDFormat is the format used in the NameIDPolicy for
	// authentication requests.
	AuthnNameIDFormat NameIDFormat

	// EncryptNameID keeps the name identifier from intermediaries, such as the browser. Authentication
	// requests then have the encrypted format in the NameIDPolicy, which requires the identity provider to
	// send an EncryptedID (SAMLCore §3.4.1.1), and MakeLogoutRequest sends the identifier as an EncryptedID,
	// encrypted to the encryption key in the metadata of the identity provider (SAMLProfiles §4.4.5), or fails
	// if it has none. A service provider can't request a particular kind of identifier to be encrypted (errata
	// E6), so AuthnNameIDFormat is then only listed in the metadata, which the identity provider may use to
	// choose one, and is the Format of the NameID that MakeLogoutRequest encrypts.
	//
	// An EncryptedID or EncryptedAttribute in an assertion is always decrypted, whether this is set or not.
	EncryptNameID bool

	// MetadataValidDuration is a duration used to calculate validUntil
	// attribute in the metadata endpoint.
	MetadataValidDuration time.Duration

	// ForceAuthn allows you to force re-authentication of users even if the user
	// has a SSO session at the IdP.
	ForceAuthn *bool

	// RequestedAuthnContext allow you to specify the requested authentication
	// context in authentication requests.
	RequestedAuthnContext *RequestedAuthnContext

	// Scoping is sent with every AuthnRequest if it is set: the identity providers that are accepted, how far the
	// request may be proxied, and on whose behalf it is made (SAMLCore §3.4.1.2).
	Scoping *Scoping

	// AllowIdpInitiated.
	AllowIDPInitiated bool

	// DefaultRedirectURI where untracked requests (as of IDPInitiated) are redirected to.
	DefaultRedirectURI string

	// SignatureVerifier, if non-nil, allows you to implement an alternative way
	// to verify signatures.
	SignatureVerifier SignatureVerifier

	// RequireExclusiveCanonicalization is the IdentityProvider field of the same name: when it is set, every XML
	// signature that the service provider verifies (on a Response, Assertion, ArtifactResponse, LogoutRequest,
	// LogoutResponse, and the rest) must use exclusive canonicalization (SAMLCore §5.4.3 and §5.4.4), and is
	// refused otherwise. It is held to before a SignatureVerifier is used, as the rest of the SAML profile is. It
	// doesn't apply to a signature on the HTTP-Redirect binding, which isn't an XML signature, or to the metadata
	// of the identity provider, which a MetadataVerifier verifies with a field of its own.
	RequireExclusiveCanonicalization bool

	// SignatureMethod, if non-empty, authentication requests will be signed.
	//
	// The method specified here must be consistent with the type of Key.
	//
	// If Key is an RSA key, then this must be one of dsig.RSASHA1SignatureMethod,
	// dsig.RSASHA256SignatureMethod, dsig.RSASHA384SignatureMethod, or
	// dsig.RSASHA512SignatureMethod:
	//
	// If Key is an ECDSA key, then this must be one of dsig.ECDSASHA1SignatureMethod,
	// dsig.ECDSASHA256SignatureMethod, dsig.ECDSASHA384SignatureMethod, or
	// dsig.ECDSASHA512SignatureMethod.
	SignatureMethod string

	// LogoutBindings specify the bindings available for SLO endpoint. If empty,
	// HTTP-POST binding is used.
	LogoutBindings []string

	// ValidateAudienceRestriction allows you to override the default audience validation
	// for an assertion. If nil, the default audience validation is used.
	ValidateAudienceRestriction func(assertion *Assertion) error

	// ValidateRequestID allows you to override the default request ID validation.
	// If nil, the default request ID validation is used.
	ValidateRequestID func(response Response, possibleRequestIDs []string) error
}

// MaxIssueDelay is the longest allowed time between the IssueInstant of a message or an assertion and the time at
// which it is received, by the service provider and by the identity provider. This is used to prevent old messages
// from being replayed. MaxClockSkew is allowed on top of it, at both ends: a message is accepted from MaxClockSkew
// before its IssueInstant until MaxIssueDelay and MaxClockSkew after it.
var MaxIssueDelay = time.Second * 90

// MaxClockSkew is how far the clock of another party may be behind or ahead of the clock of this one. It is
// allowed for, in either direction, wherever a time that another party stated is checked: an IssueInstant, a
// NotBefore, a NotOnOrAfter, and the validUntil of metadata (SAML2Int SDP-G01). It defaults to 180 seconds
// (matches shibboleth).
//
// SAML2Int SDP-G01 requires a deployment to allow between three and five minutes. The value is used as it is set
// and is not held to that range: zero checks every time exactly, which tests and a deployment whose parties share
// a clock may want, and a deployment whose peers keep time badly may need more than five minutes. Outside the
// range the deployment is outside the profile. It must not be negative, and must be set before any request is
// served.
var MaxClockSkew = time.Second * 180

// DefaultValidDuration is how long we assert that the SP metadata is valid.
const DefaultValidDuration = time.Hour * 24 * 2

// DefaultCacheDuration is how long we ask the IDP to cache the SP metadata.
const DefaultCacheDuration = time.Hour * 24 * 1

// Metadata returns the service provider metadata.
func (sp *ServiceProvider) Metadata() *EntityDescriptor {
	validDuration := DefaultValidDuration
	if sp.MetadataValidDuration > 0 {
		validDuration = sp.MetadataValidDuration
	}

	authnRequestsSigned := len(sp.SignatureMethod) > 0
	wantAssertionsSigned := true
	validUntil := TimeNow().Add(validDuration)

	var keyDescriptors []KeyDescriptor

	if sp.Certificate != nil {
		certBytes := sp.Certificate.Raw
		for _, intermediate := range sp.Intermediates {
			certBytes = append(certBytes, intermediate.Raw...)
		}
		// Decryption requires RSA, so a certificate with any other type of key must not be advertised for it.
		if _, ok := sp.Certificate.PublicKey.(*rsa.PublicKey); ok {
			keyDescriptors = append(keyDescriptors, KeyDescriptor{
				Use: "encryption",
				KeyInfo: KeyInfo{
					X509Data: X509Data{
						X509Certificates: []X509Certificate{
							{Data: base64.StdEncoding.EncodeToString(certBytes)},
						},
					},
				},
				EncryptionMethods: []EncryptionMethod{
					{Algorithm: "http://www.w3.org/2009/xmlenc11#aes128-gcm"},
					{Algorithm: "http://www.w3.org/2001/04/xmlenc#aes128-cbc"},
					{Algorithm: "http://www.w3.org/2001/04/xmlenc#aes192-cbc"},
					{Algorithm: "http://www.w3.org/2001/04/xmlenc#aes256-cbc"},
					{Algorithm: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"},
				},
			})
		}

		if len(sp.SignatureMethod) > 0 {
			keyDescriptors = append(keyDescriptors, KeyDescriptor{
				Use: "signing",
				KeyInfo: KeyInfo{
					X509Data: X509Data{
						X509Certificates: []X509Certificate{
							{Data: base64.StdEncoding.EncodeToString(certBytes)},
						},
					},
				},
			})
		}
	}

	sloEndpoints := make([]Endpoint, len(sp.LogoutBindings))
	for i, binding := range sp.LogoutBindings {
		sloEndpoints[i] = Endpoint{
			Binding:          binding,
			Location:         sp.SloURL.String(),
			ResponseLocation: sp.SloURL.String(),
		}
	}

	return &EntityDescriptor{
		EntityID:   firstSet(sp.EntityID, sp.MetadataURL.String()),
		ValidUntil: validUntil,

		SPSSODescriptors: []SPSSODescriptor{
			{
				SSODescriptor: SSODescriptor{
					RoleDescriptor: RoleDescriptor{
						ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
						KeyDescriptors:             keyDescriptors,
						ValidUntil:                 &validUntil,
					},
					SingleLogoutServices: sloEndpoints,
					NameIDFormats:        []NameIDFormat{sp.AuthnNameIDFormat},
				},
				AuthnRequestsSigned:  &authnRequestsSigned,
				WantAssertionsSigned: &wantAssertionsSigned,

				AssertionConsumerServices: []IndexedEndpoint{
					{
						Binding:  HTTPPostBinding,
						Location: sp.AcsURL.String(),
						Index:    1,
					},
					{
						Binding:  HTTPArtifactBinding,
						Location: sp.AcsURL.String(),
						Index:    2,
					},
				},
			},
		},
	}
}

// MakeRedirectAuthenticationRequest creates a SAML authentication request using
// the HTTP-Redirect binding. It returns a URL that we will redirect the user to
// in order to start the auth process.
func (sp *ServiceProvider) MakeRedirectAuthenticationRequest(relayState string) (*url.URL, error) {
	req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(HTTPRedirectBinding), HTTPRedirectBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return req.Redirect(relayState, sp)
}

// Redirect returns a URL suitable for using the redirect binding with the request.
func (r *AuthnRequest) Redirect(relayState string, sp *ServiceProvider) (*url.URL, error) {
	return redirectURL(r.Destination, "SAMLRequest", r.Element(), relayState, sp)
}

// redirectURL returns a URL for the HTTP-Redirect binding which delivers the message, signed in the
// query if the service provider has a signature method, as SAMLBind §3.4.4.1 describes.
func redirectURL(destination, parameter string, message *etree.Element, relayState string, sp *ServiceProvider) (*url.URL, error) {
	var signingContext *dsig.SigningContext

	if sp != nil && len(sp.SignatureMethod) > 0 {
		var err error
		if signingContext, err = GetSigningContext(sp); err != nil {
			return nil, err
		}
	}

	return redirectURLWithContext(destination, parameter, message, relayState, signingContext)
}

// redirectURLWithContext returns a URL for the HTTP-Redirect binding which delivers the message, signed in
// the query with signingContext unless it is nil.
func redirectURLWithContext(destination, parameter string, message *etree.Element, relayState string, signingContext *dsig.SigningContext) (*url.URL, error) {
	var encoded strings.Builder

	base64Writer := base64.NewEncoder(base64.StdEncoding, &encoded)
	compressedWriter, _ := flate.NewWriter(base64Writer, 9)
	doc := etree.NewDocument()
	doc.SetRoot(message)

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

// GetSSOBindingLocation returns URL for the IDP's Single Sign On Service binding
// of the specified type (HTTPRedirectBinding or HTTPPostBinding).
func (sp *ServiceProvider) GetSSOBindingLocation(binding string) string {
	for _, idpSSODescriptor := range sp.IDPMetadata.IDPSSODescriptors {
		for _, singleSignOnService := range idpSSODescriptor.SingleSignOnServices {
			if singleSignOnService.Binding == binding {
				return singleSignOnService.Location
			}
		}
	}

	return ""
}

// GetArtifactBindingLocation returns URL for the IDP's Artifact binding of the
// specified type.
func (sp *ServiceProvider) GetArtifactBindingLocation(binding string) string {
	for _, idpSSODescriptor := range sp.IDPMetadata.IDPSSODescriptors {
		for _, artifactResolutionService := range idpSSODescriptor.ArtifactResolutionServices {
			if artifactResolutionService.Binding == binding {
				return artifactResolutionService.Location
			}
		}
	}

	return ""
}

// GetSLOBindingLocation returns URL for the IDP's Single Log Out Service binding
// of the specified type (HTTPRedirectBinding or HTTPPostBinding).
func (sp *ServiceProvider) GetSLOBindingLocation(binding string) string {
	for _, idpSSODescriptor := range sp.IDPMetadata.IDPSSODescriptors {
		for _, singleLogoutService := range idpSSODescriptor.SingleLogoutServices {
			if singleLogoutService.Binding == binding {
				return singleLogoutService.Location
			}
		}
	}

	return ""
}

// getIDPSigningCerts returns the certificates which we can use to verify things
// signed by the IDP in PEM format, or nil if no such certificate is found.
func (sp *ServiceProvider) getIDPSigningCerts() ([]*x509.Certificate, error) {
	var certStrs []string

	// We need to include non-empty certs where the "use" attribute is
	// either set to "signing" or is missing.
	for _, idpSSODescriptor := range sp.IDPMetadata.IDPSSODescriptors {
		for _, keyDescriptor := range idpSSODescriptor.KeyDescriptors {
			if len(keyDescriptor.KeyInfo.X509Data.X509Certificates) != 0 {
				switch keyDescriptor.Use {
				case "", "signing":
					for _, certificate := range keyDescriptor.KeyInfo.X509Data.X509Certificates {
						certStrs = append(certStrs, certificate.Data)
					}
				}
			}
		}
	}

	if len(certStrs) == 0 {
		return nil, errors.New("cannot find any signing certificate in the IDP SSO descriptor")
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

		certs[i] = parsedCert
	}

	return certs, nil
}

func (sp *ServiceProvider) getCertBasedOnFingerprint(el *etree.Element) ([]*x509.Certificate, error) {
	x509CertEl := el.FindElement("./Signature/KeyInfo/X509Data/X509Certificate")
	if x509CertEl == nil {
		return nil, fmt.Errorf("cannot validate signature on %s: no certificate present", el.Tag)
	}

	if len(x509CertEl.Child) != 1 {
		return nil, fmt.Errorf("cannot validate signature on %s: x509 cert el child len != 1: %d", el.Tag, len(x509CertEl.Child))
	}

	x509CertElCharData, ok := x509CertEl.Child[0].(*etree.CharData)
	if !ok {
		return nil, fmt.Errorf("cannot validate signature on %s: x509 cert el first child not char data: %T", el.Tag, x509CertEl.Child[0])
	}

	cert, err := parseCert(x509CertElCharData.Data)
	if err != nil {
		return nil, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err)
	}

	finP, err := fingerprint(cert, *sp.IDPCertificateFingerprintAlgorithm)
	if err != nil {
		return nil, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err)
	}

	if *sp.IDPCertificateFingerprint != finP {
		return nil, fmt.Errorf("cannot validate signature on %s: fingerprint mismatch", el.Tag)
	}

	return []*x509.Certificate{cert}, nil
}

func parseCert(x509Data string) (*x509.Certificate, error) {
	// cleanup whitespace.
	regex := regexp.MustCompile(`\s+`)
	certStr := regex.ReplaceAllString(x509Data, "")

	certBytes, err := base64.StdEncoding.DecodeString(certStr)
	if err != nil {
		return nil, fmt.Errorf("parse cert, cannot base64 decode cert string: %w", err)
	}

	parsedCert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, fmt.Errorf("parse cert, cannot parse certificate: %w", err)
	}

	return parsedCert, nil
}

func fingerprint(cert *x509.Certificate, fingerprintAlgorithm string) (string, error) {
	switch fingerprintAlgorithm {
	case "http://www.w3.org/2001/04/xmlenc#sha256":
		fp := sha256.Sum256(cert.Raw)
		return fingerprintFormat(fp[:])
	case "http://www.w3.org/2001/04/xmlenc#sha512":
		fp := sha512.Sum512(cert.Raw)
		return fingerprintFormat(fp[:])
	default:
		return "", fmt.Errorf("fingerprint, unknown algorithm: %s", fingerprintAlgorithm)
	}
}

func fingerprintFormat(fp []byte) (string, error) {
	var buf bytes.Buffer

	for i, f := range fp {
		if i > 0 {
			_, err := fmt.Fprintf(&buf, ":")
			if err != nil {
				return "", fmt.Errorf("fingerprint format, print ':': %w", err)
			}
		}

		_, err := fmt.Fprintf(&buf, "%02X", f)
		if err != nil {
			return "", fmt.Errorf("fingerprint format, print bytes: %w", err)
		}
	}

	return buf.String(), nil
}

// MakeArtifactResolveRequest produces a new ArtifactResolve object to send to the idp's Artifact resolver.
func (sp *ServiceProvider) MakeArtifactResolveRequest(artifactID string) (*ArtifactResolve, error) {
	req := ArtifactResolve{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		IssueInstant: TimeNow(),
		Version:      "2.0",
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.EntityID, sp.MetadataURL.String()),
		},
		Artifact: artifactID,
	}

	if len(sp.SignatureMethod) > 0 {
		if err := sp.SignArtifactResolve(&req); err != nil {
			return nil, err
		}
	}

	return &req, nil
}

// MakeAuthenticationRequest produces a new AuthnRequest object to send to the idpURL
// that uses the specified binding (HTTPRedirectBinding or HTTPPostBinding).
func (sp *ServiceProvider) MakeAuthenticationRequest(idpURL string, binding string, resultBinding string) (*AuthnRequest, error) {
	allowCreate := true

	nameIDFormat := sp.nameIDFormat()
	if sp.EncryptNameID {
		nameIDFormat = string(EncryptedNameIDFormat)
	}

	req := AuthnRequest{
		AssertionConsumerServiceURL: sp.AcsURL.String(),
		Destination:                 idpURL,
		ProtocolBinding:             resultBinding, // default binding for the response.
		ID:                          fmt.Sprintf("id-%x", randomBytes(20)),
		IssueInstant:                TimeNow(),
		Version:                     "2.0",
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.EntityID, sp.MetadataURL.String()),
		},
		NameIDPolicy: &NameIDPolicy{
			AllowCreate: &allowCreate,
			// TODO(ross): figure out exactly policy we need
			// urn:mace:shibboleth:1.0:nameIdentifier
			// urn:oasis:names:tc:SAML:2.0:nameid-format:transient
			Format: &nameIDFormat,
		},
		ForceAuthn:            sp.ForceAuthn,
		RequestedAuthnContext: sp.RequestedAuthnContext,
		Scoping:               sp.Scoping,
	}
	// We don't need to sign the XML document if the IDP uses HTTP-Redirect binding.
	if len(sp.SignatureMethod) > 0 && binding == HTTPPostBinding {
		if err := sp.SignAuthnRequest(&req); err != nil {
			return nil, err
		}
	}

	return &req, nil
}

// GetSigningContext returns a dsig.SigningContext initialized based on the Service Provider's configuration.
func GetSigningContext(sp *ServiceProvider) (*dsig.SigningContext, error) {
	// A key that is a typed nil, such as the *rsa.PrivateKey of a failed parse, is not nil as an interface, and
	// panics when it is used.
	if isNilPrivateKey(sp.Key) {
		return nil, errors.New("cannot sign: ServiceProvider.Key is not set")
	}

	if sp.Certificate == nil {
		return nil, errors.New("cannot sign: ServiceProvider.Certificate is not set")
	}

	// TODO: add intermediates for SP.
	chain := [][]byte{sp.Certificate.Raw}

	public := sp.Key.Public()

	switch sp.SignatureMethod {
	case dsig.RSASHA1SignatureMethod,
		dsig.RSASHA256SignatureMethod,
		dsig.RSASHA384SignatureMethod,
		dsig.RSASHA512SignatureMethod:
		if _, ok := public.(*rsa.PublicKey); !ok {
			return nil, fmt.Errorf("signature method %s requires an RSA key, not %T", sp.SignatureMethod, sp.Key)
		}

	case dsig.ECDSASHA1SignatureMethod,
		dsig.ECDSASHA256SignatureMethod,
		dsig.ECDSASHA384SignatureMethod,
		dsig.ECDSASHA512SignatureMethod:
		if _, ok := public.(*ecdsa.PublicKey); !ok {
			return nil, fmt.Errorf("signature method %s requires an ECDSA key, not %T", sp.SignatureMethod, sp.Key)
		}
	default:
		return nil, fmt.Errorf("invalid signing method %s", sp.SignatureMethod)
	}

	signingContext, err := dsig.NewSigningContext(sp.Key, chain)
	if err != nil {
		return nil, err
	}

	signingContext.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(canonicalizerPrefixList)
	if err := signingContext.SetSignatureMethod(sp.SignatureMethod); err != nil {
		return nil, err
	}

	return signingContext, nil
}

// SignArtifactResolve adds the `Signature` element to the `ArtifactResolve`.
func (sp *ServiceProvider) SignArtifactResolve(req *ArtifactResolve) error {
	signingContext, err := GetSigningContext(sp)
	if err != nil {
		return err
	}

	assertionEl := req.Element()

	signedRequestEl, err := signingContext.SignEnveloped(assertionEl)
	if err != nil {
		return err
	}

	sigEl := signedRequestEl.Child[len(signedRequestEl.Child)-1]
	req.Signature = sigEl.(*etree.Element)

	return nil
}

// SignAuthnRequest adds the `Signature` element to the `AuthnRequest`.
func (sp *ServiceProvider) SignAuthnRequest(req *AuthnRequest) error {
	signingContext, err := GetSigningContext(sp)
	if err != nil {
		return err
	}

	assertionEl := req.Element()

	signedRequestEl, err := signingContext.SignEnveloped(assertionEl)
	if err != nil {
		return err
	}

	sigEl := signedRequestEl.Child[len(signedRequestEl.Child)-1]
	req.Signature = sigEl.(*etree.Element)

	return nil
}

// MakePostAuthenticationRequest creates a SAML authentication request using
// the HTTP-POST binding. It returns HTML text representing an HTML form that
// can be sent presented to a browser to initiate the login process.
func (sp *ServiceProvider) MakePostAuthenticationRequest(relayState string) ([]byte, error) {
	req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(HTTPPostBinding), HTTPPostBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return req.Post(relayState), nil
}

// Post returns an HTML form suitable for using the HTTP-POST binding with the request.
func (r *AuthnRequest) Post(relayState string) []byte {
	doc := etree.NewDocument()
	doc.SetRoot(r.Element())

	reqBuf, err := doc.WriteToBytes()
	if err != nil {
		panic(err)
	}

	encodedReqBuf := base64.StdEncoding.EncodeToString(reqBuf)

	tmpl := template.Must(template.New("saml-post-form").Parse(`` +
		`<form method="post" action="{{.URL}}" id="SAMLRequestForm">` +
		`<input type="hidden" name="SAMLRequest" value="{{.SAMLRequest}}" />` +
		`<input type="hidden" name="RelayState" value="{{.RelayState}}" />` +
		`<input id="SAMLSubmitButton" type="submit" value="Submit" />` +
		`</form>` +
		`<script>document.getElementById('SAMLSubmitButton').style.visibility="hidden";` +
		`document.getElementById('SAMLRequestForm').submit();</script>`))
	data := struct {
		URL         string
		SAMLRequest string
		RelayState  string
	}{
		URL:         r.Destination,
		SAMLRequest: encodedReqBuf,
		RelayState:  relayState,
	}

	rv := bytes.Buffer{}
	if err := tmpl.Execute(&rv, data); err != nil {
		panic(err)
	}

	return rv.Bytes()
}

// AssertionAttributes is a list of AssertionAttribute.
type AssertionAttributes []AssertionAttribute

// Get returns the assertion attribute whose Name or FriendlyName
// matches name, or nil if no matching attribute is found.
func (aa AssertionAttributes) Get(name string) *AssertionAttribute {
	for _, attr := range aa {
		if attr.Name == name {
			return &attr
		}

		if attr.FriendlyName == name {
			return &attr
		}
	}

	return nil
}

// AssertionAttribute represents an attribute of the user extracted from
// a SAML Assertion.
type AssertionAttribute struct {
	FriendlyName string
	Name         string
	Value        string
}

// InvalidResponseError is the error produced by ParseResponse when it fails.
// The underlying error is in PrivateErr. Response is the response as it was
// known at the time validation failed. Now is the time that was used to validate
// time-dependent parts of the assertion.
//
// When the identity provider answered with a status that is not a success, PrivateErr is the StatusError that
// StatusErrorFromStatus returns, which [errors.As] finds through Unwrap and which matches ErrReceivedStatus. Its
// TopLevelField and SecondLevelField are the status codes of the identity provider, such as StatusNoPassive, by
// which a service provider can tell a request that was refused from one that failed. The StatusMessage and the
// StatusDetail of the identity provider are in its debug message, as they are text of another party.
type InvalidResponseError struct {
	PrivateErr error
	Response   string
	Now        time.Time
}

// Unwrap returns PrivateErr, for [errors.Is] and [errors.As]. Error still discloses nothing of it.
func (ivr *InvalidResponseError) Unwrap() error {
	return ivr.PrivateErr
}

// Error implements the error interface. The private error is deliberately not
// disclosed.
func (ivr *InvalidResponseError) Error() string {
	return "Authentication failed"
}

// ParseResponse extracts the SAML IDP response received in req, resolves
// artifacts when necessary, validates it, and returns the verified assertion.
func (sp *ServiceProvider) ParseResponse(req *http.Request, possibleRequestIDs []string) (*Assertion, error) {
	if artifactID := req.Form.Get("SAMLart"); artifactID != "" {
		return sp.handleArtifactRequest(req.Context(), artifactID, possibleRequestIDs)
	}

	return sp.parseResponseHTTP(req, possibleRequestIDs)
}

// These are variables so that they can be changed by tests.
var (
	// maxArtifactResponseSize limits the size of a response to an ArtifactResolve.
	maxArtifactResponseSize int64 = 10 * 1024 * 1024
	// defaultArtifactResolutionTimeout is used if neither HTTPClient nor [http.DefaultClient] has a timeout.
	defaultArtifactResolutionTimeout = 30 * time.Second
)

func (sp *ServiceProvider) handleArtifactRequest(ctx context.Context, artifactID string, possibleRequestIDs []string) (*Assertion, error) {
	retErr := &InvalidResponseError{Now: TimeNow()}

	artifactResolveRequest, err := sp.MakeArtifactResolveRequest(artifactID)
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("cannot generate artifact resolution request: %s", err)
		return nil, retErr
	}

	requestBody, err := elementToBytes(artifactResolveRequest.SoapRequest())
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	req, err := http.NewRequestWithContext(ctx, "POST", sp.GetArtifactBindingLocation(SOAPBinding),
		bytes.NewReader(requestBody))
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	req.Header.Set("Content-Type", "text/xml")

	httpClient := *http.DefaultClient
	if httpClient.Timeout == 0 {
		httpClient.Timeout = defaultArtifactResolutionTimeout
	}

	if sp.HTTPClient != nil {
		httpClient = *sp.HTTPClient
	}
	// A redirect would send the signed request somewhere other than the location in the metadata.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	response, err := httpClient.Do(req) //nolint:gosec // G704: the URL is from the IdP metadata, redirects are not followed, and the artifact is only in the body.
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("cannot resolve artifact: %s", err)
		return nil, retErr
	}

	// The body is only read, so a failure to close it says nothing of what was read.
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != 200 {
		retErr.PrivateErr = fmt.Errorf("Error during artifact resolution: HTTP status %d (%s)", response.StatusCode, response.Status)
		return nil, retErr
	}

	responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxArtifactResponseSize+1))
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("Error during artifact resolution: %s", err)
		return nil, retErr
	}

	if int64(len(responseBody)) > maxArtifactResponseSize {
		retErr.PrivateErr = fmt.Errorf("Error during artifact resolution: response too large, the limit is %d bytes", maxArtifactResponseSize)
		return nil, retErr
	}

	assertion, err := sp.ParseXMLArtifactResponse(responseBody, possibleRequestIDs, artifactResolveRequest.ID, *req.URL)
	if err != nil {
		return nil, err
	}

	return assertion, nil
}

func (sp *ServiceProvider) parseResponseHTTP(req *http.Request, possibleRequestIDs []string) (*Assertion, error) {
	retErr := &InvalidResponseError{
		Now: TimeNow(),
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(req.PostForm.Get("SAMLResponse"))
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("cannot parse base64: %s", err)
		return nil, retErr
	}

	assertion, err := sp.ParseXMLResponse(rawResponseBuf, possibleRequestIDs, *req.URL)
	if err != nil {
		return nil, err
	}

	return assertion, nil
}

// ParseXMLArtifactResponse validates the SAML Artifact resolver response
// and returns the verified assertion.
//
// This function handles verifying the digital signature, and verifying
// that the specified conditions and properties are met.
//
// If the function fails it will return an InvalidResponseError whose
// properties are useful in describing which part of the parsing process
// failed. However, to discourage inadvertent disclosure the diagnostic
// information, the Error() method returns a static string.
func (sp *ServiceProvider) ParseXMLArtifactResponse(soapResponseXML []byte, possibleRequestIDs []string, artifactRequestID string, currentURL url.URL) (*Assertion, error) {
	now := TimeNow()
	retErr := &InvalidResponseError{
		Response: string(soapResponseXML),
		Now:      now,
	}

	// ensure that the response XML is well-formed before we parse it.
	if err := xmlrv.Validate(soapResponseXML); err != nil {
		retErr.PrivateErr = fmt.Errorf("invalid xml: %w", err)
		return nil, retErr
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(soapResponseXML); err != nil {
		retErr.PrivateErr = fmt.Errorf("cannot unmarshal response: %s", err)
		return nil, retErr
	}

	if doc.Root() == nil {
		retErr.PrivateErr = errors.New("invalid xml: no root")
		return nil, retErr
	}

	if doc.Root().NamespaceURI() != "http://schemas.xmlsoap.org/soap/envelope/" ||
		doc.Root().Tag != "Envelope" {
		retErr.PrivateErr = fmt.Errorf("expected a SOAP Envelope")
		return nil, retErr
	}

	soapBodyEl, err := findOneChild(doc.Root(), "http://schemas.xmlsoap.org/soap/envelope/", "Body")
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	artifactResponseEl, err := findOneChild(soapBodyEl, "urn:oasis:names:tc:SAML:2.0:protocol", "ArtifactResponse")
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	return sp.parseArtifactResponse(artifactResponseEl, possibleRequestIDs, artifactRequestID, now, currentURL)
}

func (sp *ServiceProvider) parseArtifactResponse(artifactResponseEl *etree.Element, possibleRequestIDs []string, artifactRequestID string, now time.Time, currentURL url.URL) (*Assertion, error) {
	retErr := &InvalidResponseError{
		Now:      now,
		Response: elementToString(artifactResponseEl),
	}

	// As in parseResponse, an error is acted on after the attributes have been checked.
	verifiedEl, sigErr := sp.verifySignature(artifactResponseEl)
	if sigErr == nil {
		artifactResponseEl = verifiedEl
	}

	{
		var artifactResponse ArtifactResponse
		if err := unmarshalElement(artifactResponseEl, &artifactResponse); err != nil {
			retErr.PrivateErr = err
			return nil, retErr
		}

		if artifactResponse.InResponseTo != artifactRequestID {
			retErr.PrivateErr = fmt.Errorf("`InResponseTo` does not match the artifact request ID (expected %s)", artifactRequestID)
			return nil, retErr
		}

		if err := checkIssueInstant("response", artifactResponse.IssueInstant, now, MaxIssueDelay); err != nil {
			retErr.PrivateErr = err
			return nil, retErr
		}

		if artifactResponse.Issuer != nil && artifactResponse.Issuer.Value != sp.IDPMetadata.EntityID {
			retErr.PrivateErr = fmt.Errorf("response Issuer does not match the IDP metadata (expected %q)", sp.IDPMetadata.EntityID)
			return nil, retErr
		}

		if artifactResponse.Status.StatusCode.Value != StatusSuccess {
			retErr.PrivateErr = StatusErrorFromStatus(artifactResponse.Status)
			return nil, retErr
		}
	}

	var signatureRequirement signatureRequirement

	switch sigErr {
	case nil:
		signatureRequirement = signatureNotRequired
	case errSignatureElementNotPresent:
		signatureRequirement = signatureRequired
	default:
		retErr.PrivateErr = sigErr
		return nil, retErr
	}

	responseEl, err := findOneChild(artifactResponseEl, "urn:oasis:names:tc:SAML:2.0:protocol", "Response")
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	assertion, err := sp.parseResponse(responseEl, possibleRequestIDs, now, signatureRequirement, currentURL)
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	return assertion, nil
}

// ParseXMLResponse parses and validates the SAML IDP response and
// returns the verified assertion.
//
// This function handles decrypting the message, verifying the digital
// signature on the assertion, and verifying that the specified conditions
// and properties are met.
//
// If the function fails it will return an InvalidResponseError whose
// properties are useful in describing which part of the parsing process
// failed. However, to discourage inadvertent disclosure the diagnostic
// information, the Error() method returns a static string.
func (sp *ServiceProvider) ParseXMLResponse(decodedResponseXML []byte, possibleRequestIDs []string, currentURL url.URL) (*Assertion, error) {
	now := TimeNow()

	var err error

	retErr := &InvalidResponseError{
		Now:      now,
		Response: string(decodedResponseXML),
	}

	// ensure that the response XML is well-formed before we parse it.
	if err := xmlrv.Validate(decodedResponseXML); err != nil {
		retErr.PrivateErr = fmt.Errorf("invalid xml: %w", err)
		return nil, retErr
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(decodedResponseXML); err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	if doc.Root() == nil {
		retErr.PrivateErr = errors.New("invalid xml: no root")
		return nil, retErr
	}

	assertion, err := sp.parseResponse(doc.Root(), possibleRequestIDs, now, signatureRequired, currentURL)
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	return assertion, nil
}

type signatureRequirement int

const (
	signatureRequired signatureRequirement = iota
	signatureNotRequired
)

// validateXMLResponse validates the SAML IDP response and returns
// the verified assertion.
//
// This function handles decrypting the message, verifying the digital
// signature on the assertion, and verifying that the specified conditions
// and properties are met.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *ServiceProvider) parseResponse(responseEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement, currentURL url.URL) (*Assertion, error) {
	var (
		responseSignatureErr error
		responseHasSignature bool
	)

	if signatureRequirement == signatureRequired {
		var verifiedEl *etree.Element

		verifiedEl, responseSignatureErr = sp.verifySignature(responseEl)
		if responseSignatureErr != errSignatureElementNotPresent {
			responseHasSignature = true
		}

		if responseSignatureErr == nil {
			responseEl = verifiedEl
		}

		// Note: we're deferring taking action on the signature validation until after we've
		// processed the request attributes, because certain test cases seem to require this mis-feature.
		// TODO(ross): adjust the test cases so that we can abort here if the Response signature is invalid.
	}

	// validate request attributes.
	{
		var response Response
		if err := unmarshalElement(responseEl, &response); err != nil {
			return nil, fmt.Errorf("cannot unmarshal response: %v", err)
		}

		// If the response is *not* signed, the Destination may be omitted.
		if responseHasSignature || response.Destination != "" {
			// Per section 3.4.5.2 of the SAML spec, Destination must match the location at which the response was received, i.e. currentURL.
			// Historically, we checked against the SP's ACS URL instead of currentURL, which is usually the same but may differ in query params.
			// To mitigate the risk of switching to comparing against currentURL, we still allow it if the ACS URL matches, even if the current URL doesn't.
			if response.Destination != currentURL.String() && response.Destination != sp.AcsURL.String() {
				return nil, fmt.Errorf("`Destination` does not match requested URL or AcsURL (destination %q, requested %q, acs %q)", response.Destination, currentURL.String(), sp.AcsURL.String())
			}
		}

		if err := sp.validateRequestID(response, possibleRequestIDs); err != nil {
			return nil, err
		}

		if err := checkIssueInstant("response", response.IssueInstant, now, MaxIssueDelay); err != nil {
			return nil, err
		}

		if response.Issuer != nil && response.Issuer.Value != sp.IDPMetadata.EntityID {
			return nil, fmt.Errorf("response Issuer does not match the IDP metadata (expected %q)", sp.IDPMetadata.EntityID)
		}

		if response.Status.StatusCode.Value != StatusSuccess {
			return nil, StatusErrorFromStatus(response.Status)
		}
	}

	if signatureRequirement == signatureRequired {
		switch responseSignatureErr {
		case nil:
			// since the request has a signature, none of the Assertions need one.
			signatureRequirement = signatureNotRequired
		case errSignatureElementNotPresent:
			// the request has no signature, so assertions must be signed.
			signatureRequirement = signatureRequired // nop.
		default:
			return nil, responseSignatureErr
		}
	}

	encryptedAssertionEls, err := findChildren(responseEl, "urn:oasis:names:tc:SAML:2.0:assertion", "EncryptedAssertion")
	if err != nil {
		return nil, err
	}

	assertionEls, err := findChildren(responseEl, "urn:oasis:names:tc:SAML:2.0:assertion", "Assertion")
	if err != nil {
		return nil, err
	}

	// Nothing has authenticated a Response whose assertions still need a signature: neither a signature of its own
	// nor one of an ArtifactResponse around it. Each of its assertions would be decrypted, which is an RSA
	// decryption, and have its signature verified, all for a message that anyone can send. A Response carries one
	// assertion in practice, and only the first that is valid is returned, so one with more is refused before any
	// of them is looked at. SAMLProf §4.1.4.2 allows more, but other implementations refuse them unsigned too, and
	// an assertion beside the one that is signed is a way to wrap a signature.
	if signatureRequirement == signatureRequired {
		if n := len(encryptedAssertionEls) + len(assertionEls); n > 1 {
			return nil, fmt.Errorf("an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not %d", n)
		}
	}

	var (
		errs       []error
		assertions []Assertion
	)

	for _, encryptedAssertionEl := range encryptedAssertionEls {
		assertion, err := sp.parseEncryptedAssertion(encryptedAssertionEl, possibleRequestIDs, now, signatureRequirement)
		if err != nil {
			errs = append(errs, err)
			continue
		}

		assertions = append(assertions, *assertion)
	}

	for _, assertionEl := range assertionEls {
		assertion, err := sp.parseAssertion(assertionEl, possibleRequestIDs, now, signatureRequirement)
		if err != nil {
			errs = append(errs, err)
			continue
		}

		assertions = append(assertions, *assertion)
	}

	if len(assertions) == 0 {
		if len(errs) > 0 {
			return nil, errs[0]
		}

		return nil, fmt.Errorf("expected at least one valid Assertion, none found")
	}

	// if we have at least one assertion, return the first one. It is almost universally true that valid responses
	// contain only one assertion. This is less that fully correct, but we didn't realize that there could be more
	// than one assertion at the time of establishing the public interface of ParseXMLResponse(), so for compatibility
	// we return the first one.
	return &assertions[0], nil
}

func (sp *ServiceProvider) validateRequestID(response Response, possibleRequestIDs []string) error {
	if sp.ValidateRequestID != nil {
		return sp.ValidateRequestID(response, possibleRequestIDs)
	}

	requestIDvalid := false
	if sp.AllowIDPInitiated && response.InResponseTo == "" {
		requestIDvalid = true
	} else {
		for _, possibleRequestID := range possibleRequestIDs {
			if response.InResponseTo == possibleRequestID {
				requestIDvalid = true
			}
		}
	}

	if !requestIDvalid {
		return fmt.Errorf("`InResponseTo` does not match any of the possible request IDs (expected %v)", possibleRequestIDs)
	}

	return nil
}

func (sp *ServiceProvider) parseEncryptedAssertion(encryptedAssertionEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement) (*Assertion, error) {
	// An EncryptedAssertion holds an Assertion (SAMLCore §2.3.4). Another element is refused as decryptElement
	// describes, which for CBC is with the error of a ciphertext whose padding is not valid.
	assertionEl, err := sp.elementDecrypter().decryptElement(encryptedAssertionEl, "Assertion")
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt EncryptedAssertion: %w", err)
	}

	return sp.parseAssertion(assertionEl, possibleRequestIDs, now, signatureRequirement)
}

// elementDecrypter returns the decrypter of the elements which are encrypted to the service provider.
func (sp *ServiceProvider) elementDecrypter() elementDecrypter {
	decrypter := elementDecrypter{recipient: firstSet(sp.EntityID, sp.MetadataURL.String())}

	// xmlenc refuses a key that is not an RSA key.
	if key, ok := sp.Key.(crypto.Decrypter); ok && !isNilPrivateKey(sp.Key) {
		decrypter.keys = []decryptionKey{{certificate: sp.Certificate, key: key}}
	}

	return decrypter
}

func (sp *ServiceProvider) decryptElement(encryptedEl *etree.Element) (*etree.Element, error) {
	return sp.elementDecrypter().decrypt(encryptedEl)
}

func (sp *ServiceProvider) parseAssertion(assertionEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement) (*Assertion, error) {
	if signatureRequirement == signatureRequired {
		verifiedEl, sigErr := sp.verifySignature(assertionEl)
		if sigErr != nil {
			return nil, sigErr
		}

		assertionEl = verifiedEl
	}

	// SAMLCore §6.2: an encrypted NameID or Attribute was encrypted before the assertion was signed, so it is
	// decrypted after the signature is verified, from the content that the signature covers.
	if err := sp.decryptAssertionParts(assertionEl); err != nil {
		return nil, err
	}

	// parse the assertion we just validated.
	var assertion Assertion
	if err := unmarshalElement(assertionEl, &assertion); err != nil {
		return nil, err
	}

	if err := sp.validateAssertion(&assertion, possibleRequestIDs, now); err != nil {
		return nil, err
	}

	return &assertion, nil
}

// decryptAssertionParts replaces each EncryptedID in the Subject of assertionEl and in its SubjectConfirmations
// with the NameID it holds (SAMLCore §2.2.4), and each EncryptedAttribute in its AttributeStatements with the
// Attribute it holds (SAMLCore §2.7.3.2), in the same place. The assertion that is parsed from it is then the
// same as one which was sent with them in plaintext. An EncryptedID which holds anything but a NameID isn't
// supported.
func (sp *ServiceProvider) decryptAssertionParts(assertionEl *etree.Element) error {
	decrypter := sp.elementDecrypter()

	subjectEls, err := findChildren(assertionEl, samlAssertionNamespace, "Subject")
	if err != nil {
		return err
	}

	for _, subjectEl := range subjectEls {
		confirmationEls, err := findChildren(subjectEl, samlAssertionNamespace, "SubjectConfirmation")
		if err != nil {
			return err
		}

		for _, parentEl := range append([]*etree.Element{subjectEl}, confirmationEls...) {
			if err = decryptChildElements(decrypter, parentEl, "EncryptedID", "NameID", true); err != nil {
				return err
			}
		}
	}

	statementEls, err := findChildren(assertionEl, samlAssertionNamespace, "AttributeStatement")
	if err != nil {
		return err
	}

	for _, statementEl := range statementEls {
		if err = decryptChildElements(decrypter, statementEl, "EncryptedAttribute", "Attribute", false); err != nil {
			return err
		}
	}

	return nil
}

// decryptChildElements replaces each child of parentEl which is the SAML encrypted element named encryptedTag with
// the element named tag that it holds. With single there may be only one, and no element named tag beside it, as
// for the identifier of a subject, where the schema has a choice of one.
func decryptChildElements(decrypter elementDecrypter, parentEl *etree.Element, encryptedTag, tag string, single bool) error {
	encryptedEls, err := findChildren(parentEl, samlAssertionNamespace, encryptedTag)
	if err != nil || len(encryptedEls) == 0 {
		return err
	}

	if single {
		plainEls, err := findChildren(parentEl, samlAssertionNamespace, tag)
		if err != nil {
			return err
		}

		if len(encryptedEls)+len(plainEls) != 1 {
			return fmt.Errorf("the %s has more than one of %s and %s", parentEl.Tag, tag, encryptedTag)
		}
	}

	for _, encryptedEl := range encryptedEls {
		plainEl, err := decrypter.decryptElement(encryptedEl, tag)
		if err != nil {
			return fmt.Errorf("failed to decrypt %s: %w", encryptedTag, err)
		}

		index := encryptedEl.Index()
		parentEl.RemoveChildAt(index)
		parentEl.InsertChildAt(index, plainEl)
	}

	return nil
}

// DecryptNameID returns the NameID that an EncryptedID element holds (SAMLCore §2.2.4), decrypted with Key. It is
// for an EncryptedID that ParseResponse doesn't see, such as that of a LogoutRequest the identity provider sent
// (SAMLCore §3.7.1). The caller must first verify the signature of the message, and pass the EncryptedID of the
// content that the signature covers (SAMLCore §6.2, errata E93). The error may describe why decryption failed,
// and must not be sent to the peer.
func (sp *ServiceProvider) DecryptNameID(encryptedID *etree.Element) (*NameID, error) {
	if encryptedID == nil {
		return nil, errors.New("there is no EncryptedID")
	}

	return sp.elementDecrypter().decryptNameID(encryptedID)
}

// idpElementEncrypter returns the encrypter of elements to the identity provider: to the first key in its metadata
// that is for encryption, or else the first that is for any use, which it can encrypt to, with the algorithms
// negotiated from the EncryptionMethods of that key (SAMLProfiles §4.4.5, SAMLMeta §2.4.1.1). The key is an RSA
// key, which the key is transported to with RSA-OAEP, or an elliptic curve key on P-256, P-384 or P-521, with which
// a key is agreed by ECDH-ES.
func (sp *ServiceProvider) idpElementEncrypter() (*elementEncrypter, error) {
	if sp.IDPMetadata == nil {
		return nil, errors.New("cannot encrypt to the identity provider without its metadata")
	}

	policy, err := (*IdentityProvider)(nil).encryptionPolicy()
	if err != nil {
		return nil, err
	}

	for _, use := range []string{"encryption", ""} {
		for _, descriptor := range sp.IDPMetadata.IDPSSODescriptors {
			for _, keyDescriptor := range descriptor.KeyDescriptors {
				if keyDescriptor.Use != use {
					continue
				}

				cert, err := parseCert(firstCertificateData(keyDescriptor))
				if err != nil {
					continue
				}

				if !isEncryptableKey(cert.PublicKey) {
					continue
				}

				encrypter, err := policy.encrypterFor(keyDescriptor.EncryptionMethods, Issuance{}, cert.PublicKey)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", sp.IDPMetadata.EntityID, err)
				}

				return &elementEncrypter{certificate: cert, encrypter: encrypter, recipient: sp.IDPMetadata.EntityID}, nil
			}
		}
	}

	return nil, fmt.Errorf("the identity provider %q has no encryption key in its metadata that can be encrypted to", sp.IDPMetadata.EntityID)
}

// validateAssertion checks that the conditions specified in assertion match
// the requirements to accept. If validation fails, it returns an error describing
// the failure. (The digital signature on the assertion is not checked -- this
// should be done before calling this function).
func (sp *ServiceProvider) validateAssertion(assertion *Assertion, possibleRequestIDs []string, now time.Time) error {
	if err := checkIssueInstant("assertion", assertion.IssueInstant, now, MaxIssueDelay); err != nil {
		return err
	}

	if assertion.Issuer.Value != sp.IDPMetadata.EntityID {
		return fmt.Errorf("issuer is not %q", sp.IDPMetadata.EntityID)
	}

	if err := sp.validateSubjectConfirmations(assertion, possibleRequestIDs, now); err != nil {
		return err
	}

	if assertion.Conditions != nil {
		if beforeValidity(assertion.Conditions.NotBefore, now) {
			return fmt.Errorf("assertion Conditions is not yet valid")
		}

		if pastValidity(assertion.Conditions.NotOnOrAfter, now) {
			return fmt.Errorf("assertion Conditions is expired")
		}
	}

	if err := sp.validateAudienceRestriction(assertion); err != nil {
		return err
	}

	return nil
}

func (sp *ServiceProvider) validateSubjectConfirmations(assertion *Assertion, possibleRequestIDs []string, now time.Time) error {
	if assertion.Subject == nil {
		return fmt.Errorf("assertion Subject does not contain a bearer SubjectConfirmation")
	}

	var failures []string

	for _, subjectConfirmation := range assertion.Subject.SubjectConfirmations {
		if subjectConfirmation.Method != "urn:oasis:names:tc:SAML:2.0:cm:bearer" {
			continue
		}

		err := sp.validateBearerSubjectConfirmation(subjectConfirmation, possibleRequestIDs, now)
		if err == nil {
			return nil
		}

		if !slices.Contains(failures, err.Error()) {
			failures = append(failures, err.Error())
		}
	}

	if len(failures) == 0 {
		return fmt.Errorf("assertion Subject does not contain a bearer SubjectConfirmation")
	}

	return errors.New(strings.Join(failures, "; "))
}

func (sp *ServiceProvider) validateBearerSubjectConfirmation(subjectConfirmation SubjectConfirmation, possibleRequestIDs []string, now time.Time) error {
	data := subjectConfirmation.SubjectConfirmationData
	if data == nil {
		return fmt.Errorf("assertion SubjectConfirmation does not contain SubjectConfirmationData")
	}

	if !sp.AllowIDPInitiated || data.InResponseTo != "" {
		if !slices.Contains(possibleRequestIDs, data.InResponseTo) {
			return fmt.Errorf("assertion SubjectConfirmation one of the possible request IDs (%v)", possibleRequestIDs)
		}
	}

	if data.Recipient != sp.AcsURL.String() {
		return fmt.Errorf("assertion SubjectConfirmation Recipient is not %s", sp.AcsURL.String())
	}

	if pastValidity(data.NotOnOrAfter, now) {
		return fmt.Errorf("assertion SubjectConfirmationData is expired")
	}

	return nil
}

func (sp *ServiceProvider) validateAudienceRestriction(assertion *Assertion) error {
	if sp.ValidateAudienceRestriction != nil {
		if err := sp.ValidateAudienceRestriction(assertion); err != nil {
			return fmt.Errorf("audience restriction validation failed: %w", err)
		}

		return nil
	}

	if assertion.Conditions == nil || len(assertion.Conditions.AudienceRestrictions) == 0 {
		return fmt.Errorf("assertion Conditions does not contain an AudienceRestriction")
	}

	audience := firstSet(sp.EntityID, sp.MetadataURL.String())

	for _, audienceRestriction := range assertion.Conditions.AudienceRestrictions {
		if !slices.ContainsFunc(audienceRestriction.Audiences, func(a Audience) bool { return a.Value == audience }) {
			return fmt.Errorf("assertion Conditions AudienceRestriction does not contain %q", audience)
		}
	}

	return nil
}

var errSignatureElementNotPresent = errors.New("signature element not present")

// validateSignature returns nil iff the Signature embedded in the element is valid.
func (sp *ServiceProvider) validateSignature(el *etree.Element) error {
	_, err := sp.verifySignature(el)
	return err
}

// verifySignature checks the Signature embedded in the element and returns the content to use.
//
// That is what the signature covers rather than el, which can differ. For example, exclusive
// canonicalization omits unused namespace declarations, while encoding/xml matches attributes against
// xmlns:name. A SignatureVerifier doesn't return this content, so el is returned after it succeeds and
// unmarshalElement is left to remove those declarations.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *ServiceProvider) verifySignature(el *etree.Element) (*etree.Element, error) {
	sigEl, err := findChild(el, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return nil, err
	}

	if sigEl == nil {
		return nil, errSignatureElementNotPresent
	}

	var certs []*x509.Certificate
	if sp.IDPMetadata != nil && sp.IDPCertificateFingerprint == nil && sp.IDPCertificateFingerprintAlgorithm == nil && sp.IDPCertificate == nil {
		certs, err = sp.getIDPSigningCerts()
		if err != nil {
			return nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
		}
	}

	if sp.IDPMetadata != nil && sp.IDPCertificateFingerprint != nil && sp.IDPCertificateFingerprintAlgorithm != nil && sp.IDPCertificate == nil {
		certs, err = sp.getCertBasedOnFingerprint(el)
		if err != nil {
			return nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
		}
	}

	if sp.IDPMetadata != nil && sp.IDPCertificateFingerprint == nil && sp.IDPCertificateFingerprintAlgorithm == nil && sp.IDPCertificate != nil {
		cert, err := parseCert(*sp.IDPCertificate)
		if err != nil {
			return nil, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err)
		}

		certs = append(certs, cert)
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("cannot validate signature on %s: saml config not set up properly, specify either idp metadata url, fingerprints or actual certificate", el.Tag)
	}

	validationContext, detached, err := signatureValidationContext(el, certs, sp.signaturePolicy())
	if err != nil {
		return nil, err
	}

	if sp.SignatureVerifier != nil {
		// A SignatureVerifier needn't hold the signature to the SAML profile as Validate does, so it is done here.
		if err := validationContext.CheckSignatureProfile(detached); err != nil {
			return nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
		}

		if err := sp.SignatureVerifier.VerifySignature(validationContext, detached); err != nil {
			return nil, err
		}

		return el, nil
	}

	verified, err := validationContext.Validate(detached)
	if err != nil {
		return nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	return verified, nil
}

// signatureValidationContext returns the context for validating the signature on el with the given
// certificates and the algorithms of the policy, and the element to pass to it.
func signatureValidationContext(el *etree.Element, certs []*x509.Certificate, policy *signaturePolicy) (*dsig.ValidationContext, *etree.Element, error) {
	certificateStore := dsig.MemoryX509CertificateStore{
		Roots: certs,
	}

	validationContext := dsig.NewDefaultValidationContext(&certificateStore)

	validationContext.IdAttribute = "ID"
	validationContext.SignatureMethods = policy.signatureMethods
	validationContext.DigestMethods = policy.digestMethods
	validationContext.RequireExclusiveCanonicalization = policy.requireExclusiveCanonicalization

	if Clock != nil {
		validationContext.Clock = Clock
	}

	// Some SAML responses contain a RSAKeyValue element. One of two things is happening here:
	//
	// (1) We're getting something signed by a key we already know about -- the public key
	//     of the signing cert provided in the metadata.
	// (2) We're getting something signed by a key we *don't* know about, and which we have
	//     no ability to verify.
	//
	// The best course of action is to just remove the KeyInfo so that dsig falls back to
	// verifying against the public key provided in the metadata.
	if el.FindElement("./Signature/KeyInfo/X509Data/X509Certificate") == nil {
		if sigEl := el.FindElement("./Signature"); sigEl != nil {
			if keyInfo := sigEl.FindElement("KeyInfo"); keyInfo != nil {
				sigEl.RemoveChild(keyInfo)
			}
		}
	}

	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	ctx, err = ctx.SubContext(el)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	detached, err := etreeutils.NSDetatch(ctx, el)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	return validationContext, detached, nil
}

// SignLogoutRequest adds the `Signature` element to the `LogoutRequest`.
func (sp *ServiceProvider) SignLogoutRequest(req *LogoutRequest) error {
	signingContext, err := GetSigningContext(sp)
	if err != nil {
		return err
	}

	assertionEl := req.Element()

	signedRequestEl, err := signingContext.SignEnveloped(assertionEl)
	if err != nil {
		return err
	}

	sigEl := signedRequestEl.Child[len(signedRequestEl.Child)-1]
	req.Signature = sigEl.(*etree.Element)

	return nil
}

// MakeLogoutRequest produces a new LogoutRequest object for idpURL. With EncryptNameID it identifies the
// principal with an EncryptedID in place of the NameID.
func (sp *ServiceProvider) MakeLogoutRequest(idpURL, nameID string) (*LogoutRequest, error) {
	req := LogoutRequest{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		IssueInstant: TimeNow(),
		Version:      "2.0",
		Destination:  idpURL,
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.EntityID, sp.MetadataURL.String()),
		},
		NameID: &NameID{
			Format:          sp.nameIDFormat(),
			Value:           nameID,
			NameQualifier:   sp.IDPMetadata.EntityID,
			SPNameQualifier: sp.Metadata().EntityID,
		},
	}

	// SAMLCore §6.2: the NameID is encrypted first, and the signature is then calculated over the message
	// which contains the EncryptedID.
	if sp.EncryptNameID {
		encrypter, err := sp.idpElementEncrypter()
		if err != nil {
			return nil, err
		}

		if req.EncryptedID, err = encrypter.encryptNameID(req.NameID); err != nil {
			return nil, fmt.Errorf("cannot encrypt the NameID: %w", err)
		}

		req.NameID = nil
	}

	if sp.SignatureMethod != "" {
		if err := sp.SignLogoutRequest(&req); err != nil {
			return nil, err
		}
	}

	return &req, nil
}

// MakeRedirectLogoutRequest creates a SAML authentication request using
// the HTTP-Redirect binding. It returns a URL that we will redirect the user to
// in order to start the auth process.
func (sp *ServiceProvider) MakeRedirectLogoutRequest(nameID, relayState string) (*url.URL, error) {
	req, err := sp.MakeLogoutRequest(sp.GetSLOBindingLocation(HTTPRedirectBinding), nameID)
	if err != nil {
		return nil, err
	}

	return req.Redirect(relayState, sp)
}

// Redirect returns a URL suitable for using the redirect binding with the request, which is signed in
// the query if the service provider has a signature method.
func (r *LogoutRequest) Redirect(relayState string, sp *ServiceProvider) (*url.URL, error) {
	// SAMLBind §3.4.4.1 requires any signature on the message to be removed, as it is signed in the query.
	unsigned := *r
	unsigned.Signature = nil

	return redirectURL(r.Destination, "SAMLRequest", unsigned.Element(), relayState, sp)
}

// MakePostLogoutRequest creates a SAML authentication request using
// the HTTP-POST binding. It returns HTML text representing an HTML form that
// can be sent presented to a browser to initiate the logout process.
func (sp *ServiceProvider) MakePostLogoutRequest(nameID, relayState string) ([]byte, error) {
	req, err := sp.MakeLogoutRequest(sp.GetSLOBindingLocation(HTTPPostBinding), nameID)
	if err != nil {
		return nil, err
	}

	return req.Post(relayState), nil
}

// Post returns an HTML form suitable for using the HTTP-POST binding with the request.
func (r *LogoutRequest) Post(relayState string) []byte {
	doc := etree.NewDocument()
	doc.SetRoot(r.Element())

	reqBuf, err := doc.WriteToBytes()
	if err != nil {
		panic(err)
	}

	encodedReqBuf := base64.StdEncoding.EncodeToString(reqBuf)

	tmpl := template.Must(template.New("saml-post-form").Parse(`` +
		`<form method="post" action="{{.URL}}" id="SAMLRequestForm">` +
		`<input type="hidden" name="SAMLRequest" value="{{.SAMLRequest}}" />` +
		`<input type="hidden" name="RelayState" value="{{.RelayState}}" />` +
		`<input id="SAMLSubmitButton" type="submit" value="Submit" />` +
		`</form>` +
		`<script>document.getElementById('SAMLSubmitButton').style.visibility="hidden";` +
		`document.getElementById('SAMLRequestForm').submit();</script>`))
	data := struct {
		URL         string
		SAMLRequest string
		RelayState  string
	}{
		URL:         r.Destination,
		SAMLRequest: encodedReqBuf,
		RelayState:  relayState,
	}

	rv := bytes.Buffer{}
	if err := tmpl.Execute(&rv, data); err != nil {
		panic(err)
	}

	return rv.Bytes()
}

// MakeLogoutResponse produces a new LogoutResponse object for idpURL and logoutRequestID.
func (sp *ServiceProvider) MakeLogoutResponse(idpURL, logoutRequestID string) (*LogoutResponse, error) {
	response := LogoutResponse{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		InResponseTo: logoutRequestID,
		Version:      "2.0",
		IssueInstant: TimeNow(),
		Destination:  idpURL,
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.EntityID, sp.MetadataURL.String()),
		},
		Status: Status{
			StatusCode: StatusCode{
				Value: StatusSuccess,
			},
		},
	}

	if sp.SignatureMethod != "" {
		if err := sp.SignLogoutResponse(&response); err != nil {
			return nil, err
		}
	}

	return &response, nil
}

// MakeRedirectLogoutResponse creates a SAML LogoutResponse using
// the HTTP-Redirect binding. It returns a URL that we will redirect the user to
// for LogoutResponse.
func (sp *ServiceProvider) MakeRedirectLogoutResponse(logoutRequestID, relayState string) (*url.URL, error) {
	resp, err := sp.MakeLogoutResponse(sp.GetSLOBindingLocation(HTTPRedirectBinding), logoutRequestID)
	if err != nil {
		return nil, err
	}

	return resp.Redirect(relayState, sp)
}

// Redirect returns a URL suitable for using the redirect binding with the LogoutResponse, which is
// signed in the query if the service provider has a signature method.
func (r *LogoutResponse) Redirect(relayState string, sp *ServiceProvider) (*url.URL, error) {
	// SAMLBind §3.4.4.1 requires any signature on the message to be removed, as it is signed in the query.
	unsigned := *r
	unsigned.Signature = nil

	return redirectURL(r.Destination, "SAMLResponse", unsigned.Element(), relayState, sp)
}

// MakePostLogoutResponse creates a SAML LogoutResponse using
// the HTTP-POST binding. It returns HTML text representing an HTML form that
// can be sent presented to a browser for LogoutResponse.
func (sp *ServiceProvider) MakePostLogoutResponse(logoutRequestID, relayState string) ([]byte, error) {
	resp, err := sp.MakeLogoutResponse(sp.GetSLOBindingLocation(HTTPPostBinding), logoutRequestID)
	if err != nil {
		return nil, err
	}

	return resp.Post(relayState), nil
}

// Post returns an HTML form suitable for using the HTTP-POST binding with the LogoutResponse.
func (r *LogoutResponse) Post(relayState string) []byte {
	doc := etree.NewDocument()
	doc.SetRoot(r.Element())

	reqBuf, err := doc.WriteToBytes()
	if err != nil {
		panic(err)
	}

	encodedReqBuf := base64.StdEncoding.EncodeToString(reqBuf)

	tmpl := template.Must(template.New("saml-post-form").Parse(`` +
		`<form method="post" action="{{.URL}}" id="SAMLResponseForm">` +
		`<input type="hidden" name="SAMLResponse" value="{{.SAMLResponse}}" />` +
		`<input type="hidden" name="RelayState" value="{{.RelayState}}" />` +
		`<input id="SAMLSubmitButton" type="submit" value="Submit" />` +
		`</form>` +
		`<script>document.getElementById('SAMLSubmitButton').style.visibility="hidden";` +
		`document.getElementById('SAMLResponseForm').submit();</script>`))
	data := struct {
		URL          string
		SAMLResponse string
		RelayState   string
	}{
		URL:          r.Destination,
		SAMLResponse: encodedReqBuf,
		RelayState:   relayState,
	}

	rv := bytes.Buffer{}
	if err := tmpl.Execute(&rv, data); err != nil {
		panic(err)
	}

	return rv.Bytes()
}

// SignLogoutResponse adds the `Signature` element to the `LogoutResponse`.
func (sp *ServiceProvider) SignLogoutResponse(resp *LogoutResponse) error {
	signingContext, err := GetSigningContext(sp)
	if err != nil {
		return err
	}

	assertionEl := resp.Element()

	signedRequestEl, err := signingContext.SignEnveloped(assertionEl)
	if err != nil {
		return err
	}

	sigEl := signedRequestEl.Child[len(signedRequestEl.Child)-1]
	resp.Signature = sigEl.(*etree.Element)

	return nil
}

func (sp *ServiceProvider) nameIDFormat() string {
	var nameIDFormat string

	switch sp.AuthnNameIDFormat {
	case "":
		// To maintain library back-compat, use "transient" if unset.
		nameIDFormat = string(TransientNameIDFormat)
	case UnspecifiedNameIDFormat:
		// Spec defines an empty value as "unspecified" so don't set one.
	default:
		nameIDFormat = string(sp.AuthnNameIDFormat)
	}

	return nameIDFormat
}

// ValidateLogoutResponseRequest validates the LogoutResponse content from the request. See
// ValidateLogoutResponseForm for possibleRequestIDs.
func (sp *ServiceProvider) ValidateLogoutResponseRequest(req *http.Request, possibleRequestIDs []string) error {
	parameters, err := redirectParameters(req.URL.RawQuery)
	if err != nil {
		return &InvalidResponseError{Now: TimeNow(), PrivateErr: err}
	}

	if parameters["SAMLResponse"] != "" {
		return sp.ValidateLogoutResponseRedirect(req.URL, possibleRequestIDs)
	}

	if err = req.ParseForm(); err != nil {
		return fmt.Errorf("unable to parse form: %v", err)
	}

	return sp.ValidateLogoutResponseForm(req.PostForm.Get("SAMLResponse"), possibleRequestIDs)
}

// ValidateLogoutResponseForm returns a nil error if the logout response is valid.
//
// The response must be in response to one of possibleRequestIDs, which are the IDs of the requests the
// caller has sent and not yet received a response to. Use MakeLogoutRequest to obtain the ID of a
// request, then send it with its Redirect or Post method. A caller should stop accepting an ID once it
// has been used, or a response can be replayed until it expires.
func (sp *ServiceProvider) ValidateLogoutResponseForm(postFormData string, possibleRequestIDs []string) error {
	retErr := &InvalidResponseError{
		Now: TimeNow(),
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(postFormData)
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("unable to parse base64: %s", err)
		return retErr
	}

	retErr.Response = string(rawResponseBuf)

	// TODO(ross): add test case for this (SLO does not have tests right now).
	if err := xmlrv.Validate(rawResponseBuf); err != nil {
		return fmt.Errorf("response contains invalid XML: %w", err)
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(rawResponseBuf); err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	verifiedEl, err := sp.verifySignature(doc.Root())
	if err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	var resp LogoutResponse
	if err := unmarshalElement(verifiedEl, &resp); err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	return sp.validateLogoutResponse(&resp, possibleRequestIDs)
}

// ValidateLogoutResponseRedirect returns a nil error if the logout response in the query of the URL
// is valid. The URL must be as it was received, because the signature covers the query as it was sent.
// See ValidateLogoutResponseForm for possibleRequestIDs.
//
// The signature must be in the SigAlg and Signature parameters as SAMLBind §3.4.4.1 requires, or else
// embedded in the message, which that section does not allow but some identity providers send.
//
// URL Binding appears to be gzip / flate encoded
// See https://www.oasis-open.org/committees/download.php/20645/sstc-saml-tech-overview-2%200-draft-10.pdf  6.6.
func (sp *ServiceProvider) ValidateLogoutResponseRedirect(u *url.URL, possibleRequestIDs []string) error {
	retErr := &InvalidResponseError{
		Now: TimeNow(),
	}

	parameters, err := redirectParameters(u.RawQuery)
	if err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	_, hasSignature := parameters["Signature"]
	_, hasAlgorithm := parameters["SigAlg"]

	signedInQuery := hasSignature || hasAlgorithm
	if signedInQuery {
		certificates, err := sp.redirectSigningCertificates()
		if err != nil {
			retErr.PrivateErr = err
			return retErr
		}

		if err := verifyRedirectSignature(u.RawQuery, "SAMLResponse", certificateVerificationKeys(certificates), anySignaturePolicy); err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	queryParameterData, err := url.QueryUnescape(parameters["SAMLResponse"])
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("unable to parse SAMLResponse: %s", err)
		return retErr
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(queryParameterData)
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("unable to parse base64: %s", err)
		return retErr
	}

	retErr.Response = string(rawResponseBuf)

	gr, err := io.ReadAll(newSaferFlateReader(bytes.NewBuffer(rawResponseBuf)))
	if err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	if err := xmlrv.Validate(gr); err != nil {
		return err
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(gr); err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	// A signature in the query covers the whole message, so all of it is verified content.
	verifiedEl := doc.Root()
	if !signedInQuery {
		verifiedEl, err = sp.verifySignature(doc.Root())
		if err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	var resp LogoutResponse
	if err := unmarshalElement(verifiedEl, &resp); err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	return sp.validateLogoutResponse(&resp, possibleRequestIDs)
}

// redirectSigningCertificates returns the certificates which can verify a signature in the query. A
// fingerprint selects from the certificates in the metadata, because a query has no certificate.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *ServiceProvider) redirectSigningCertificates() ([]*x509.Certificate, error) {
	hasFingerprint := sp.IDPCertificateFingerprint != nil && sp.IDPCertificateFingerprintAlgorithm != nil
	switch {
	case sp.IDPMetadata == nil:
		return nil, errors.New("cannot validate signature: identity provider metadata is not set")
	case sp.IDPCertificate != nil && sp.IDPCertificateFingerprint == nil && sp.IDPCertificateFingerprintAlgorithm == nil:
		certificate, err := parseCert(*sp.IDPCertificate)
		if err != nil {
			return nil, fmt.Errorf("cannot validate signature: %w", err)
		}

		return []*x509.Certificate{certificate}, nil
	case sp.IDPCertificate == nil && sp.IDPCertificateFingerprint == nil && sp.IDPCertificateFingerprintAlgorithm == nil:
		return sp.getIDPSigningCerts()
	case sp.IDPCertificate == nil && hasFingerprint:
		certificates, err := sp.getIDPSigningCerts()
		if err != nil {
			return nil, err
		}

		matching := make([]*x509.Certificate, 0, len(certificates))
		for _, certificate := range certificates {
			value, err := fingerprint(certificate, *sp.IDPCertificateFingerprintAlgorithm)
			if err != nil {
				return nil, fmt.Errorf("cannot validate signature: %w", err)
			}

			if value == *sp.IDPCertificateFingerprint {
				matching = append(matching, certificate)
			}
		}

		if len(matching) == 0 {
			return nil, errors.New("cannot validate signature: fingerprint mismatch")
		}

		return matching, nil
	default:
		return nil, errors.New("cannot validate signature: saml config not set up properly, specify either idp metadata url, fingerprints or actual certificate")
	}
}

// validateLogoutResponse validates the LogoutResponse fields. Returns a nil error if the LogoutResponse is valid.
func (sp *ServiceProvider) validateLogoutResponse(resp *LogoutResponse, possibleRequestIDs []string) error {
	if resp.Destination != sp.SloURL.String() {
		return fmt.Errorf("`Destination` does not match SloURL (expected %q)", sp.SloURL.String())
	}

	if err := checkIssueInstant("response", resp.IssueInstant, TimeNow(), MaxIssueDelay); err != nil {
		return err
	}

	if resp.Issuer == nil || resp.Issuer.Value != sp.IDPMetadata.EntityID {
		return fmt.Errorf("issuer does not match the IDP metadata (expected %q)", sp.IDPMetadata.EntityID)
	}
	// Logout is always in response to a request, so unlike a Response there is no unsolicited form.
	if resp.InResponseTo == "" || !slices.Contains(possibleRequestIDs, resp.InResponseTo) {
		return fmt.Errorf("`InResponseTo` does not match any of the possible request IDs (expected %v)", possibleRequestIDs)
	}

	if resp.Status.StatusCode.Value != StatusSuccess {
		return fmt.Errorf("status code was not %s: %w", StatusSuccess, StatusErrorFromStatus(resp.Status))
	}

	return nil
}

func firstSet(a, b string) string {
	if a == "" {
		return b
	}

	return a
}

// findChildren returns all the elements matching childNS/childTag that are direct children of parentEl.
func findChildren(parentEl *etree.Element, childNS string, childTag string) ([]*etree.Element, error) {
	var (
		rv        []*etree.Element
		parentCtx *etreeutils.NSContext
	)

	for _, childEl := range parentEl.ChildElements() {
		if childEl.Tag != childTag {
			continue
		}

		// The context of parentEl is the same for every child, so it is built once, for the first that may match.
		if parentCtx == nil {
			ctx, err := etreeutils.NSBuildParentContext(parentEl)
			if err != nil {
				return nil, err
			}

			if ctx, err = ctx.SubContext(parentEl); err != nil {
				return nil, err
			}

			parentCtx = &ctx
		}

		ctx, err := parentCtx.SubContext(childEl)
		if err != nil {
			return nil, err
		}

		ns, err := ctx.LookupPrefix(childEl.Space)
		if err != nil {
			return nil, fmt.Errorf("[%s]:%s cannot find prefix %s: %v", childNS, childTag, childEl.Space, err)
		}

		if ns != childNS {
			continue
		}

		rv = append(rv, childEl)
	}

	return rv, nil
}

// findOneChild finds the specified child element. Returns an error if the element doesn't exist.
func findOneChild(parentEl *etree.Element, childNS string, childTag string) (*etree.Element, error) {
	children, err := findChildren(parentEl, childNS, childTag)
	if err != nil {
		return nil, err
	}

	switch len(children) {
	case 0:
		return nil, fmt.Errorf("cannot find %s:%s element", childNS, childTag)
	case 1:
		return children[0], nil
	default:
		return nil, fmt.Errorf("expected exactly one %s:%s element", childNS, childTag)
	}
}

// findChild finds the specified child element. Returns (nil, nil) of the element doesn't exist.
func findChild(parentEl *etree.Element, childNS string, childTag string) (*etree.Element, error) {
	children, err := findChildren(parentEl, childNS, childTag)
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

func elementToBytes(el *etree.Element) ([]byte, error) {
	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}

	if ctx, err = ctx.SubContext(el); err != nil {
		return nil, err
	}

	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())

	// Only what's in scope at el is copied, for the prefixes that el and its descendants use. A
	// declaration elsewhere in the document, or below el, must not change the namespace of anything
	// else. Those below el stay with their descendants, so a prefix may not be in scope here.
	for _, childEl := range append([]*etree.Element{el}, el.FindElements(".//*")...) {
		if childEl.Space == "xml" {
			continue
		}

		uri, err := ctx.LookupPrefix(childEl.Space)

		var undeclared etreeutils.ErrUndeclaredNSPrefix
		if errors.As(err, &undeclared) {
			continue
		}

		if err != nil {
			return nil, err
		}

		key := "xmlns:" + childEl.Space
		if childEl.Space == "" {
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

// unmarshalElement serializes el into v by serializing el and then parsing it with [xml.Unmarshal].
func unmarshalElement(el *etree.Element, v interface{}) error {
	buf, err := elementToBytes(el)
	if err != nil {
		return err
	}

	// This has to follow elementToBytes, which adds declarations to the root of the subtree.
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(buf); err != nil {
		return err
	}

	doc.SetRoot(removeUnusedNamespaceDeclarations(doc.Root()))

	if buf, err = doc.WriteToBytes(); err != nil {
		return err
	}

	return xml.Unmarshal(buf, v)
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

func elementToString(el *etree.Element) string {
	buf, err := elementToBytes(el)
	if err != nil {
		return ""
	}

	return string(buf)
}
