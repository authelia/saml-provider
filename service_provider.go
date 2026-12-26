// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/base64binary"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/rsakey"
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
	// Store has the metadata of the identity provider, and what the service provider records. It is asked like Config,
	// and is required. ServiceProviderStore is the implementation with a field for each.
	Store ServiceProviderStorage

	// Config is asked for each setting whenever it is needed, with the context that the caller passed or that of the
	// request that is served, so one that depends on the context can configure each operation differently. It is
	// required. ServiceProviderConfig is the implementation with a field for each setting.
	Config ServiceProviderConfigurator

	// metadata is the metadata of the identity provider that an operation uses throughout, which withCurrentIDPMetadata
	// sets on the copy that it returns.
	metadata *EntityDescriptor
}

// NewServiceProvider returns a ServiceProvider with the store and the config.
func NewServiceProvider(store ServiceProviderStorage, config ServiceProviderConfigurator) *ServiceProvider {
	return &ServiceProvider{Store: store, Config: config}
}

// clockSkew returns the clock skew that MaxClockSkew allows.
func (sp *ServiceProvider) clockSkew(ctx context.Context) clockSkew {
	return newClockSkew(sp.Config.GetMaxClockSkew(ctx))
}

// now returns the time of the Clock.
func (sp *ServiceProvider) now(ctx context.Context) time.Time {
	return clockTime(sp.Config.GetClock(ctx))
}

// maxIssueDelay returns MaxIssueDelay, or DefaultMaxIssueDelay if it is not set.
func (sp *ServiceProvider) maxIssueDelay(ctx context.Context) time.Duration {
	if sp.Config.GetMaxIssueDelay(ctx) == 0 {
		return DefaultMaxIssueDelay
	}

	return sp.Config.GetMaxIssueDelay(ctx)
}

// Metadata returns the service provider metadata. It lists SignatureMethods and DigestMethods, or their defaults, as the
// algorithms that the service provider accepts.
func (sp *ServiceProvider) Metadata(ctx context.Context) *EntityDescriptor {
	validDuration := DefaultValidDuration
	if sp.Config.GetMetadataValidDuration(ctx) > 0 {
		validDuration = sp.Config.GetMetadataValidDuration(ctx)
	}

	authnRequestsSigned := sp.signsAuthnRequests(ctx)
	wantAssertionsSigned := true
	validUntil := RelaxedTime{Time: sp.now(ctx).Add(validDuration)}

	var keyDescriptors []KeyDescriptor

	// The signing key is first, as WSO2 Identity Server only imports the first key, and only if it is for signing. The key is
	// published even if SignatureMethod is empty, as an ArtifactResolve and logout messages are signed with it all the same.
	if sp.Config.GetCertificate(ctx) != nil && (sp.Config.GetSignatureMethod(ctx) != "" || !isNilPrivateKey(sp.Config.GetKey(ctx))) {
		keyDescriptors = append(keyDescriptors, KeyDescriptor{
			Use: "signing",
			KeyInfo: KeyInfo{
				X509Data: X509Data{
					X509Certificates: []X509Certificate{
						{Data: base64.StdEncoding.EncodeToString(sp.Config.GetCertificate(ctx).Raw)},
					},
				},
			},
		})
	}

	if descriptor, ok := sp.encryptionKeyDescriptor(ctx); ok {
		keyDescriptors = append(keyDescriptors, descriptor)
	}

	sloEndpoints := make([]Endpoint, len(sp.Config.GetLogoutBindings(ctx)))
	for i, binding := range sp.Config.GetLogoutBindings(ctx) {
		sloEndpoints[i] = Endpoint{Binding: binding, Location: urlString(sp.Config.GetSloURL(ctx))}

		// A response over SOAP comes back on the connection of the request.
		if binding != SOAPBinding {
			sloEndpoints[i].ResponseLocation = urlString(sp.Config.GetSloURL(ctx))
		}
	}

	var nameIDFormats []NameIDFormat
	if sp.Config.GetAuthnNameIDFormat(ctx) != "" {
		nameIDFormats = append(nameIDFormats, sp.Config.GetAuthnNameIDFormat(ctx))
	}

	metadata := &EntityDescriptor{
		EntityID:   firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx))),
		ValidUntil: validUntil,

		SPSSODescriptors: []SPSSODescriptor{
			{
				SSODescriptor: SSODescriptor{
					RoleDescriptor: RoleDescriptor{
						ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
						KeyDescriptors:             keyDescriptors,
					},
					SingleLogoutServices: sloEndpoints,
					NameIDFormats:        nameIDFormats,
				},
				AuthnRequestsSigned:  &authnRequestsSigned,
				WantAssertionsSigned: &wantAssertionsSigned,

				AssertionConsumerServices: sp.assertionConsumerServices(ctx),
			},
		},
	}

	// Metadata Profile for Algorithm Support §2.4. Nothing is listed when the lists can't be used, as every signed message
	// is then refused.
	if policy, err := sp.signaturePolicy(ctx); err == nil {
		metadata.describeSignaturePolicy(policy)
	}

	return metadata
}

// assertionConsumerServices returns the endpoints that the metadata lists for responses.
func (sp *ServiceProvider) assertionConsumerServices(ctx context.Context) []IndexedEndpoint {
	return []IndexedEndpoint{
		{
			Binding:  HTTPPostBinding,
			Location: urlString(sp.Config.GetAcsURL(ctx)),
			Index:    1,
		},
		{
			Binding:  HTTPArtifactBinding,
			Location: urlString(sp.Config.GetAcsURL(ctx)),
			Index:    2,
		},
		{
			Binding:  HTTPPostSimpleSignBinding,
			Location: urlString(sp.Config.GetAcsURL(ctx)),
			Index:    3,
		},
	}
}

// requestAcs has req name the AssertionConsumerService that receives the response on binding: by its location and binding,
// or by its index if RequestAcsByIndex is set. A request must not have both (SAMLCore §3.4.1).
func (sp *ServiceProvider) requestAcs(ctx context.Context, req *AuthnRequest, binding string) error {
	if !sp.Config.GetRequestAcsByIndex(ctx) {
		req.AssertionConsumerServiceURL, req.ProtocolBinding = urlString(sp.Config.GetAcsURL(ctx)), binding

		return nil
	}

	for _, endpoint := range sp.assertionConsumerServices(ctx) {
		if endpoint.Binding == binding {
			req.AssertionConsumerServiceIndex = strconv.Itoa(endpoint.Index)

			return nil
		}
	}

	return fmt.Errorf("saml: the metadata has no AssertionConsumerService to request by index for the binding %q", binding)
}

// scriptNonce returns the nonce of ScriptNonce for r, or an empty string if it is not set.
func (sp *ServiceProvider) scriptNonce(r *http.Request) string {
	ctx := r.Context()

	if sp.Config.GetScriptNonce(ctx) == nil {
		return ""
	}

	return sp.Config.GetScriptNonce(ctx)(r)
}

// MakeRedirectAuthenticationRequest creates a SAML authentication request using
// the HTTP-Redirect binding. It returns a URL that we will redirect the user to
// in order to start the auth process.
func (sp *ServiceProvider) MakeRedirectAuthenticationRequest(ctx context.Context, relayState string) (*url.URL, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	location := sp.GetSSOBindingLocation(ctx, HTTPRedirectBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleSignOnService", HTTPRedirectBinding)
	}

	req, err := sp.MakeAuthenticationRequest(ctx, location, HTTPRedirectBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return req.Redirect(ctx, relayState, sp)
}

// Redirect returns a URL suitable for using the redirect binding with the request, which is signed in
// the query if the service provider has a signature method.
// It returns an error that matches ErrRelayStateTooLong for a relayState that CheckRelayState refuses.
func (r *AuthnRequest) Redirect(ctx context.Context, relayState string, sp *ServiceProvider) (*url.URL, error) {
	if err := sp.CheckRelayState(ctx, relayState); err != nil {
		return nil, err
	}

	// SAMLBind §3.4.4.1 requires any signature on the message to be removed, as it is signed in the query.
	unsigned := *r
	unsigned.Signature = nil

	return redirectURL(ctx, r.Destination, unsigned.Element(), relayState, sp)
}

// redirectURL returns a URL for the HTTP-Redirect binding which delivers the request, signed in the
// query if the service provider has a signature method, as SAMLBind §3.4.4.1 describes.
func redirectURL(ctx context.Context, destination string, message *etree.Element, relayState string, sp *ServiceProvider) (*url.URL, error) {
	var signingContext *dsig.SigningContext

	if sp != nil && sp.signsAuthnRequests(ctx) {
		var err error
		if signingContext, err = sp.messageSigningContext(ctx, destination); err != nil {
			return nil, err
		}
	}

	return redirectURLWithContext(destination, "SAMLRequest", message, relayState, signingContext)
}

// redirectURLWithContext returns a URL for the HTTP-Redirect binding which delivers the message, signed in
// the query with signingContext unless it is nil.
func redirectURLWithContext(destination, parameter string, message *etree.Element, relayState string, signingContext *dsig.SigningContext) (*url.URL, error) {
	if err := checkXMLCharacters(message); err != nil {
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

// GetSSOBindingLocation returns URL for the IDP's Single Sign On Service binding
// of the specified type (HTTPRedirectBinding, HTTPPostBinding or HTTPPostSimpleSignBinding), or "" if there
// is none or CurrentIDPMetadata returns an error. One that is not https is passed over, unless
// AllowInsecureIdentityProviderEndpoints is set.
func (sp *ServiceProvider) GetSSOBindingLocation(ctx context.Context, binding string) string {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return ""
	}

	for _, idpSSODescriptor := range metadata.IDPSSODescriptors {
		for _, singleSignOnService := range idpSSODescriptor.SingleSignOnServices {
			if singleSignOnService.Binding == binding && sp.checkIDPEndpoint(ctx, singleSignOnService.Location) == nil {
				return singleSignOnService.Location
			}
		}
	}

	return ""
}

// GetArtifactBindingLocation returns URL for the IDP's Artifact binding of the
// specified type, or "" if there
// is none or CurrentIDPMetadata returns an error. If there are several, it is the first, but an artifact is resolved at
// the one that its EndpointIndex names.
func (sp *ServiceProvider) GetArtifactBindingLocation(ctx context.Context, binding string) string {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return ""
	}

	for _, idpSSODescriptor := range metadata.IDPSSODescriptors {
		for _, artifactResolutionService := range idpSSODescriptor.ArtifactResolutionServices {
			if artifactResolutionService.Binding == binding {
				return artifactResolutionService.Location
			}
		}
	}

	return ""
}

// GetSLOBindingLocation returns URL for the IDP's Single Log Out Service binding
// of the specified type (HTTPRedirectBinding, HTTPPostBinding or HTTPPostSimpleSignBinding), or "" if there
// is none or CurrentIDPMetadata returns an error. One that is not https is passed over, unless
// AllowInsecureIdentityProviderEndpoints is set.
func (sp *ServiceProvider) GetSLOBindingLocation(ctx context.Context, binding string) string {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return ""
	}

	for _, idpSSODescriptor := range metadata.IDPSSODescriptors {
		for _, singleLogoutService := range idpSSODescriptor.SingleLogoutServices {
			if singleLogoutService.Binding == binding && sp.checkIDPEndpoint(ctx, singleLogoutService.Location) == nil {
				return singleLogoutService.Location
			}
		}
	}

	return ""
}

// getIDPSigningCerts returns the certificates which we can use to verify things
// signed by the IDP in PEM format, or nil if no such certificate is found.
func (sp *ServiceProvider) getIDPSigningCerts(ctx context.Context) ([]*x509.Certificate, error) {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	var keyDescriptors []KeyDescriptor
	for _, descriptor := range metadata.IDPSSODescriptors {
		keyDescriptors = append(keyDescriptors, descriptor.KeyDescriptors...)
	}

	certs, err := signingCertsOf(keyDescriptors)
	if err == nil && len(certs) == 0 {
		err = errors.New("cannot find any signing certificate in the IDP SSO descriptor")
	}

	return certs, err
}

// signingCertsOf returns the certificates of keyDescriptors that are for signing or for any use, which may be none.
func signingCertsOf(keyDescriptors []KeyDescriptor) ([]*x509.Certificate, error) {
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

func (sp *ServiceProvider) getCertBasedOnFingerprint(ctx context.Context, el *etree.Element) ([]*x509.Certificate, error) {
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

	finP, err := fingerprint(cert, *sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx))
	if err != nil {
		return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	if *sp.Config.GetIDPCertificateFingerprint(ctx) != finP {
		return nil, responseFailure(ErrUntrustedCertificate, fmt.Errorf("cannot validate signature on %s: fingerprint mismatch", el.Tag))
	}

	return []*x509.Certificate{cert}, nil
}

func parseCert(x509Data string) (*x509.Certificate, error) {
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

// MakeArtifactResolveRequest produces a new ArtifactResolve object to send to idpURL, the Location of the
// ArtifactResolutionService of the identity provider that the EndpointIndex of the artifact names.
//
// It is signed if the service provider has a Key, with SignatureMethod or the default for the key, as the identity
// provider must authenticate the sender before it returns a message that is meant for it (SAMLBind §3.6.5.2). Without a
// Key, HTTPClient must authenticate the service provider, such as with a TLS client certificate, which SAMLProf §4.1.4.4
// and §5.4.1 allow in place of the signature. The IdentityProvider of this package only accepts that when its
// SOAPRequesterAuthenticator does, such as a TLSClientCertificateAuthenticator, and otherwise requires the signature.
func (sp *ServiceProvider) MakeArtifactResolveRequest(ctx context.Context, idpURL, artifactID string) (*ArtifactResolve, error) {
	req := ArtifactResolve{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		IssueInstant: RelaxedTime{Time: sp.now(ctx)},
		Version:      "2.0",
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx))),
		},
		Destination: idpURL,
		Artifact:    artifactID,
	}

	if sp.Config.GetSignatureMethod(ctx) != "" || !isNilPrivateKey(sp.Config.GetKey(ctx)) {
		if err := sp.SignArtifactResolve(ctx, &req); err != nil {
			return nil, err
		}
	}

	return &req, nil
}

// MakeAuthenticationRequest produces a new AuthnRequest object to send to the idpURL
// that uses the specified binding (HTTPRedirectBinding, HTTPPostBinding or HTTPPostSimpleSignBinding). The response is requested on resultBinding.
// It returns an error that wraps ErrInsecureEndpoint if idpURL is not https, unless
// AllowInsecureIdentityProviderEndpoints is set.
func (sp *ServiceProvider) MakeAuthenticationRequest(ctx context.Context, idpURL string, binding string, resultBinding string) (*AuthnRequest, error) {
	if err := sp.checkIDPEndpoint(ctx, idpURL); err != nil {
		return nil, err
	}

	req := AuthnRequest{
		Destination:  idpURL,
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		IssueInstant: RelaxedTime{Time: sp.now(ctx)},
		Version:      "2.0",
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx))),
		},
		NameIDPolicy:          sp.nameIDPolicy(ctx),
		ForceAuthn:            sp.Config.GetForceAuthn(ctx),
		RequestedAuthnContext: sp.Config.GetRequestedAuthnContext(ctx),
		Scoping:               sp.Config.GetScoping(ctx),
	}

	if err := sp.requestAcs(ctx, &req, resultBinding); err != nil {
		return nil, err
	}

	// We don't need to sign the XML document if the IDP uses HTTP-Redirect binding.
	if sp.signsAuthnRequests(ctx) && (binding == HTTPPostBinding || binding == HTTPPostSimpleSignBinding) {
		if err := sp.SignAuthnRequest(ctx, &req); err != nil {
			return nil, err
		}
	} else if err := checkXMLCharacters(req.Element()); err != nil {
		return nil, err
	}

	return &req, nil
}

// GetSigningContext returns the dsig.SigningContext that the service provider signs a message to the identity provider
// with, which has the algorithms that SignatureMethod describes.
func GetSigningContext(ctx context.Context, sp *ServiceProvider) (*dsig.SigningContext, error) {
	return sp.messageSigningContext(ctx, "")
}

// messageSigningContext returns a context which signs a message to the identity provider with SignatureMethod. If that is
// empty it signs with the first alg:SigningMethod and alg:DigestMethod in the metadata of the identity provider that Key
// can be used with, as the Metadata Profile for Algorithm Support §2.5 requires, or the default for the key if there is
// none. SHA-1 is not chosen this way, as §2.6 warns of metadata that has a peer step down to a weaker algorithm. The
// algorithms are those of the role that has an endpoint at destination, which a message is sent to, or of the first
// IDPSSODescriptor if none has.
func (sp *ServiceProvider) messageSigningContext(ctx context.Context, destination string) (*dsig.SigningContext, error) {
	return sp.signingContextOf(ctx, destination, "")
}

// signingContextOf is messageSigningContext for a message with the element name message, which says which role it is
// for if more than one kind of role has an endpoint at destination. See identityProviderRole.
func (sp *ServiceProvider) signingContextOf(ctx context.Context, destination, message string) (*dsig.SigningContext, error) {
	signingContext, err := sp.defaultSigningContext(ctx)
	if err != nil || sp.Config.GetSignatureMethod(ctx) != "" {
		return signingContext, err
	}

	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return signingContext, nil
	}

	role := identityProviderRole(metadata, destination, message)
	if role == nil {
		return signingContext, nil
	}

	keys := []SigningKey{{Certificate: sp.Config.GetCertificate(ctx)}}

	if _, method, ok := negotiateSigningKey(metadata.SigningMethods(role), keys); ok {
		if err = signingContext.SetSignatureMethod(method); err != nil {
			return nil, err
		}
	}

	for _, listed := range metadata.DigestMethods(role) {
		if slices.Contains(negotiatedDigestMethods, listed.Algorithm) {
			return signingContext, signingContext.SetDigestMethod(listed.Algorithm)
		}
	}

	return signingContext, nil
}

// signsAuthnRequests returns whether the service provider signs an AuthnRequest, which it does whenever it can, as SAMLCore
// §3.4.1 recommends, unless SendUnsignedAuthnRequests is set.
func (sp *ServiceProvider) signsAuthnRequests(ctx context.Context) bool {
	return !sp.Config.GetSendUnsignedAuthnRequests(ctx) && (sp.Config.GetSignatureMethod(ctx) != "" || !isNilPrivateKey(sp.Config.GetKey(ctx)))
}

// defaultSigningContext returns a context which signs with SignatureMethod, or the default for the key if that is empty.
func (sp *ServiceProvider) defaultSigningContext(ctx context.Context) (*dsig.SigningContext, error) {
	if sp.Config.GetSignatureMethod(ctx) != "" || isNilPrivateKey(sp.Config.GetKey(ctx)) {
		return sp.signingContextWith(ctx, sp.Config.GetSignatureMethod(ctx))
	}

	if method := dsig.DefaultSignatureMethod(sp.Config.GetKey(ctx).Public()); method != "" {
		return sp.signingContextWith(ctx, method)
	}

	// The identifiers of ML-DSA are experimental, so it is not a default, but the key has only one.
	if public, ok := sp.Config.GetKey(ctx).Public().(*mldsa.PublicKey); ok {
		return nil, fmt.Errorf("cannot sign: ServiceProviderConfig.SignatureMethod must be set to %q to sign with the ML-DSA key of ServiceProviderConfig.Key", dsig.MLDSASignatureMethod(public))
	}

	return nil, fmt.Errorf("cannot sign: ServiceProviderConfig.Key is a %T, which is neither an RSA nor an ECDSA key", sp.Config.GetKey(ctx))
}

// signingContextWith returns a context which signs with Key and the signature method, and whose signatures have
// Certificate and then each of Intermediates in their KeyInfo.
func (sp *ServiceProvider) signingContextWith(ctx context.Context, signatureMethod string) (*dsig.SigningContext, error) {
	// A key that is a typed nil, such as the *rsa.PrivateKey of a failed parse, is not nil as an interface, and
	// panics when it is used.
	if isNilPrivateKey(sp.Config.GetKey(ctx)) {
		return nil, errors.New("cannot sign: ServiceProviderConfig.Key is not set")
	}

	if sp.Config.GetCertificate(ctx) == nil {
		return nil, errors.New("cannot sign: ServiceProviderConfig.Certificate is not set")
	}

	chain := make([][]byte, 0, 1+len(sp.Config.GetIntermediates(ctx)))

	chain = append(chain, sp.Config.GetCertificate(ctx).Raw)
	for i, cert := range sp.Config.GetIntermediates(ctx) {
		if cert == nil {
			return nil, fmt.Errorf("cannot sign: ServiceProviderConfig.Intermediates[%d] is nil", i)
		}

		chain = append(chain, cert.Raw)
	}

	public := sp.Config.GetKey(ctx).Public()

	method, ok := dsig.LookupSignatureMethod(signatureMethod)
	if !ok {
		return nil, fmt.Errorf("invalid signing method %s", signatureMethod)
	}

	if !method.IsFor(public) {
		return nil, fmt.Errorf("signature method %s requires an %s key, not %T", signatureMethod, method.PublicKeyAlgorithm, sp.Config.GetKey(ctx))
	}

	signingContext, err := dsig.NewSigningContext(sp.Config.GetKey(ctx), chain)
	if err != nil {
		return nil, err
	}

	signingContext.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(canonicalizerPrefixList)
	if err := signingContext.SetSignatureMethod(signatureMethod); err != nil {
		return nil, err
	}

	return signingContext, nil
}

// SignArtifactResolve adds the `Signature` element to the `ArtifactResolve`. It signs with SignatureMethod, or the default
// for the type of Key if that is empty.
func (sp *ServiceProvider) SignArtifactResolve(ctx context.Context, req *ArtifactResolve) error {
	signingContext, err := sp.messageSigningContext(ctx, req.Destination)
	if err != nil {
		return err
	}

	_, err = signMessageEnveloped(signingContext, req)

	return err
}

// SignAuthnRequest adds the `Signature` element to the `AuthnRequest`.
func (sp *ServiceProvider) SignAuthnRequest(ctx context.Context, req *AuthnRequest) error {
	signingContext, err := sp.messageSigningContext(ctx, req.Destination)
	if err != nil {
		return err
	}

	_, err = signMessageEnveloped(signingContext, req)

	return err
}

// MakePostAuthenticationRequest creates a SAML authentication request using
// the HTTP-POST binding. It returns HTML text representing an HTML form that
// can be sent presented to a browser to initiate the login process.
func (sp *ServiceProvider) MakePostAuthenticationRequest(ctx context.Context, relayState string) ([]byte, error) {
	if err := sp.CheckRelayState(ctx, relayState); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	location := sp.GetSSOBindingLocation(ctx, HTTPPostBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleSignOnService", HTTPPostBinding)
	}

	req, err := sp.MakeAuthenticationRequest(ctx, location, HTTPPostBinding, HTTPPostBinding)
	if err != nil {
		return nil, err
	}

	return req.Post(relayState), nil
}

// Post returns an HTML form suitable for using the HTTP-POST binding with the request. It is for the body of a page, which
// SAMLBind §3.5.4 requires to be XHTML. The caller must check relayState with ServiceProvider.CheckRelayState.
func (r *AuthnRequest) Post(relayState string) []byte {
	return r.PostWithNonce(relayState, "")
}

// PostWithNonce is like Post, and puts nonce on the script that submits the form, for a page with a
// Content-Security-Policy that allows scripts by nonce. There is no nonce attribute if it is empty.
func (r *AuthnRequest) PostWithNonce(relayState, nonce string) []byte {
	return postMessageForm("SAMLRequest", r.Destination, r.Element(), relayState, nonce)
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

// InvalidResponseError is the error produced by ParseResponse, and by the validation of a LogoutResponse, when it fails.
// The underlying error is in PrivateErr. Response is the response as it was
// known at the time validation failed. Now is the time that was used to validate
// time-dependent parts of the assertion.
//
// When the identity provider answered with a status that is not a success, PrivateErr is the StatusError that
// StatusErrorFromStatus returns, which [errors.As] finds through Unwrap and which matches ErrReceivedStatus. Its
// TopLevelField and SecondLevelField are the status codes of the identity provider, such as StatusNoPassive, by
// which a service provider can tell a request that was refused from one that failed. The StatusMessage and the
// StatusDetail of the identity provider are in its debug message, as they are text of another party.
//
// Every other failure is a StatusError as well, which [errors.Is] tells apart:
//
//   - ErrMalformedRequest: the message can't be read.
//   - ErrSignatureRequired: there is no signature where one is required.
//   - ErrInvalidSignature: a signature is not valid. It may also match ErrCertificateNotCurrent, or
//     ErrUntrustedCertificate, which is only a hint.
//   - ErrDecryptionFailed: the assertion, or a part of it, can't be decrypted.
//   - ErrIssuerMismatch: it is from another identity provider.
//   - ErrDestinationMismatch: its Destination or Recipient is another one.
//   - ErrInResponseToMismatch: it is not the response to one of the requests that are possible.
//   - ErrResponseExpired and ErrResponseNotYetValid: it is too old, or from the future.
//   - ErrAudienceMismatch: the assertion is for another service provider.
//   - ErrAuthnContextMismatch: the user did not authenticate in the way that RequestedAuthnContext asks for.
//   - ErrAuthnTooOld: the user authenticated longer ago than MaxAuthnAge or ForceAuthn allows.
//   - ErrReplayed: the assertion was accepted before, or the artifact was received before.
//   - ErrArtifactResolution: the artifact can't be exchanged for the message.
//   - ErrInvalidResponse: it is not valid in another way, such as without an assertion.
//   - ErrServerError: the service provider is not configured, has no current metadata of the identity provider, or its
//     ReplayStore failed, so that it isn't known whether the message is valid.
//
// An assertion with several bearer confirmations, none of which holds, matches the error of each.
//
// The StatusError has the codes that this package gives to the failure, so check for ErrReceivedStatus before its
// TopLevelField or SecondLevelField is taken for what the identity provider answered. None of it is for the user agent:
// the reason that a message was refused helps whoever is trying to have a forged one accepted.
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
//
// A posted response with a SigAlg or Signature field is one of the HTTP-POST-SimpleSign binding (SimpleSign §2.10). It
// is refused if that signature isn't valid, whatever else is signed. As the signature covers the whole message, with the
// RelayState, the assertions need not be signed themselves, but an XML signature that is present must be valid too. The
// keys are those for the HTTP-Redirect binding, and a KeyInfo field is ignored. SignatureVerifier does not apply to it.
func (sp *ServiceProvider) ParseResponse(req *http.Request, possibleRequestIDs []string) (*VerifiedAssertion, error) {
	if artifactID := req.Form.Get("SAMLart"); artifactID != "" {
		return verifiedAssertion(sp.handleArtifactRequest(req.Context(), artifactID, possibleRequestIDs))
	}

	return verifiedAssertion(sp.parseResponseHTTP(req, possibleRequestIDs))
}

func (sp *ServiceProvider) handleArtifactRequest(ctx context.Context, artifactID string, possibleRequestIDs []string) (*Assertion, error) {
	retErr := &InvalidResponseError{Now: sp.now(ctx)}

	// The copy of the service provider that is made next has the store for assertions as its ReplayStore.
	store := sp.artifactReplayStore(ctx)

	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, err)
		return nil, retErr
	}

	artifact, err := sp.receiveArtifact(ctx, artifactID)
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("invalid artifact: %w", err)
		return nil, retErr
	}

	if err = sp.consumeArtifact(ctx, store, artifact.Artifact); err != nil {
		retErr.PrivateErr = replayFailure(err)
		return nil, retErr
	}

	artifactResolveRequest, err := sp.MakeArtifactResolveRequest(ctx, artifact.location, artifactID)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, fmt.Errorf("cannot generate artifact resolution request: %w", err))
		return nil, retErr
	}

	responseBody, err := sp.postSOAP(ctx, artifact.location, artifactResolveRequest.SoapRequest(), ErrArtifactResolution)
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("cannot resolve artifact: %w", err)
		return nil, retErr
	}

	currentURL, err := url.Parse(artifact.location)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, err)
		return nil, retErr
	}

	assertion, err := sp.parseXMLArtifactResponse(ctx, responseBody, possibleRequestIDs, artifactResolveRequest.ID, *currentURL)
	if err != nil {
		return nil, err
	}

	return assertion, nil
}

func (sp *ServiceProvider) parseResponseHTTP(req *http.Request, possibleRequestIDs []string) (*Assertion, error) {
	ctx := req.Context()

	retErr := &InvalidResponseError{
		Now: sp.now(ctx),
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(req.PostForm.Get("SAMLResponse"))
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("cannot parse base64: %w", err))
		return nil, retErr
	}

	detached := detachedSignature{simple: readSimpleSignature(req.PostForm), message: rawResponseBuf, relayState: req.PostForm.Get("RelayState")}

	assertion, err := sp.parseXMLResponse(req.Context(), rawResponseBuf, detached, possibleRequestIDs, *req.URL)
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
//
// The assertion is returned once. The same one again, in whatever response, is refused with an error that matches
// ErrReplayed, as ServiceProviderStore.ReplayStore describes. The store is given ctx.
func (sp *ServiceProvider) ParseXMLArtifactResponse(ctx context.Context, soapResponseXML []byte, possibleRequestIDs []string, artifactRequestID string, currentURL url.URL) (*VerifiedAssertion, error) {
	return verifiedAssertion(sp.parseXMLArtifactResponse(ctx, soapResponseXML, possibleRequestIDs, artifactRequestID, currentURL))
}

func (sp *ServiceProvider) parseXMLArtifactResponse(ctx context.Context, soapResponseXML []byte, possibleRequestIDs []string, artifactRequestID string, currentURL url.URL) (*Assertion, error) {
	now := sp.now(ctx)
	retErr := &InvalidResponseError{
		Response: string(soapResponseXML),
		Now:      now,
	}

	artifactResponseEl, err := parseSOAPResponse(soapResponseXML, "ArtifactResponse")
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	return sp.parseArtifactResponse(ctx, artifactResponseEl, possibleRequestIDs, artifactRequestID, now, currentURL)
}

func (sp *ServiceProvider) parseArtifactResponse(ctx context.Context, artifactResponseEl *etree.Element, possibleRequestIDs []string, artifactRequestID string, now time.Time, currentURL url.URL) (*Assertion, error) {
	retErr := &InvalidResponseError{
		Now:      now,
		Response: elementToString(artifactResponseEl),
	}

	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, err)
		return nil, retErr
	}

	metadata := sp.metadata

	receivedArtifactResponseEl := artifactResponseEl
	signatureRequirement := signatureRequired

	// SAMLCore §3.2.2: nothing in a response whose signature is invalid may be relied on.
	switch verifiedEl, err := sp.verifySignature(ctx, artifactResponseEl); err {
	case nil:
		artifactResponseEl = verifiedEl
		signatureRequirement = signatureNotRequired
	case errSignatureElementNotPresent:
	default:
		retErr.PrivateErr = err
		return nil, retErr
	}

	{
		var artifactResponse ArtifactResponse
		if err := unmarshalElement(artifactResponseEl, &artifactResponse); err != nil {
			retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
			return nil, retErr
		}

		if artifactResponse.InResponseTo != artifactRequestID {
			retErr.PrivateErr = responseFailure(ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match the artifact request ID (expected %s)", artifactRequestID))
			return nil, retErr
		}

		if err := sp.checkResponseInstant(ctx, "response", artifactResponse.IssueInstant.Time, now); err != nil {
			retErr.PrivateErr = err
			return nil, retErr
		}

		if artifactResponse.Issuer != nil && artifactResponse.Issuer.Value != metadata.EntityID {
			retErr.PrivateErr = responseFailure(ErrIssuerMismatch, fmt.Errorf("response Issuer does not match the IDP metadata (expected %q)", metadata.EntityID))
			return nil, retErr
		}

		if artifactResponse.Status.StatusCode.Value != StatusSuccess {
			retErr.PrivateErr = StatusErrorFromStatus(artifactResponse.Status)
			return nil, retErr
		}
	}

	responseEl, err := findOneChild(artifactResponseEl, "urn:oasis:names:tc:SAML:2.0:protocol", "Response")
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrInvalidResponse, err)
		return nil, retErr
	}

	receivedResponseEl, err := findOneChild(receivedArtifactResponseEl, "urn:oasis:names:tc:SAML:2.0:protocol", "Response")
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrInvalidResponse, err)
		return nil, retErr
	}

	assertion, err := sp.parseResponse(ctx, responseEl, receivedResponseEl, possibleRequestIDs, now, signatureRequirement, currentURL)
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
//
// The assertion is returned once. The same one again, in whatever response, is refused with an error that matches
// ErrReplayed, as ServiceProviderStore.ReplayStore describes. The store is given ctx.
func (sp *ServiceProvider) ParseXMLResponse(ctx context.Context, decodedResponseXML []byte, possibleRequestIDs []string, currentURL url.URL) (*VerifiedAssertion, error) {
	return verifiedAssertion(sp.parseXMLResponse(ctx, decodedResponseXML, detachedSignature{}, possibleRequestIDs, currentURL))
}

// parseXMLResponse is ParseXMLResponse for a response that detached is the signature of, if it is present.
func (sp *ServiceProvider) parseXMLResponse(ctx context.Context, decodedResponseXML []byte, detached detachedSignature, possibleRequestIDs []string, currentURL url.URL) (*Assertion, error) {
	now := sp.now(ctx)

	var err error

	retErr := &InvalidResponseError{
		Now:      now,
		Response: string(decodedResponseXML),
	}

	// ensure that the response XML is well-formed before we parse it.
	if err := xmlrv.Validate(decodedResponseXML); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("invalid xml: %w", err))
		return nil, retErr
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(decodedResponseXML); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return nil, retErr
	}

	if doc.Root() == nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, errors.New("invalid xml: no root"))
		return nil, retErr
	}

	requirement := signatureRequired

	if detached.present() {
		if sp, err = sp.withCurrentIDPMetadata(ctx); err != nil {
			retErr.PrivateErr = responseFailure(ErrServerError, err)
			return nil, retErr
		}

		if err = sp.verifyDetachedSignature(ctx, detached, "SAMLResponse"); err != nil {
			retErr.PrivateErr = err
			return nil, retErr
		}

		requirement = signatureOfBinding
	}

	assertion, err := sp.parseResponse(ctx, doc.Root(), doc.Root(), possibleRequestIDs, now, requirement, currentURL)
	if err != nil {
		retErr.PrivateErr = err
		return nil, retErr
	}

	return assertion, nil
}

type signatureRequirement int

// validateXMLResponse validates the SAML IDP response and returns
// the verified assertion.
//
// This function handles decrypting the message, verifying the digital
// signature on the assertion, and verifying that the specified conditions
// and properties are met.
//
// With signatureNotRequired the signature of the ArtifactResponse that holds the Response has verified, and
// responseEl is from the content that it covers. receivedEl is the same Response as it was received, which its own
// signature and those of its assertions are verified on (see receivedChildren), and is otherwise responseEl.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *ServiceProvider) parseResponse(ctx context.Context, responseEl, receivedEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement, currentURL url.URL) (*Assertion, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, responseFailure(ErrServerError, err)
	}

	metadata := sp.metadata

	// destinationRequired is whether the signature of the Response is what authenticates it, and not that of an
	// ArtifactResponse.
	destinationRequired := signatureRequirement == signatureOfBinding
	if signatureRequirement == signatureOfBinding {
		signatureRequirement = signatureNotRequired
	}

	// SAMLCore §3.2.2 has a signature that is present be verified, also where that of an ArtifactResponse covers the
	// Response, and nothing in a Response whose signature is invalid be relied on. So it is refused here, before any
	// of it is used. Without a signature its assertions must be signed, or be covered by that of the ArtifactResponse.
	switch verifiedEl, err := sp.verifySignature(ctx, receivedEl); err {
	case nil:
		if signatureRequirement == signatureRequired {
			responseEl = verifiedEl
			signatureRequirement = signatureNotRequired
			destinationRequired = true
		}
	case errSignatureElementNotPresent:
	default:
		return nil, err
	}

	// validate request attributes.
	{
		var response Response
		if err := unmarshalElement(responseEl, &response); err != nil {
			return nil, responseFailure(ErrMalformedRequest, fmt.Errorf("cannot unmarshal response: %w", err))
		}

		// If the response is *not* signed, the Destination may be omitted.
		if destinationRequired || response.Destination != "" {
			// Per section 3.4.5.2 of the SAML spec, Destination must match the location at which the response was received, i.e. currentURL.
			// Historically, we checked against the SP's ACS URL instead of currentURL, which is usually the same but may differ in query params.
			// To mitigate the risk of switching to comparing against currentURL, we still allow it if the ACS URL matches, even if the current URL doesn't.
			if response.Destination != currentURL.String() && response.Destination != urlString(sp.Config.GetAcsURL(ctx)) {
				return nil, responseFailure(ErrDestinationMismatch, fmt.Errorf("`Destination` does not match requested URL or AcsURL (destination %q, requested %q, acs %q)", untrustedValue(response.Destination), currentURL.String(), urlString(sp.Config.GetAcsURL(ctx))))
			}
		}

		if err := sp.validateRequestID(ctx, response, possibleRequestIDs); err != nil {
			return nil, err
		}

		if err := sp.checkResponseInstant(ctx, "response", response.IssueInstant.Time, now); err != nil {
			return nil, err
		}

		if response.Issuer != nil && response.Issuer.Value != metadata.EntityID {
			return nil, responseFailure(ErrIssuerMismatch, fmt.Errorf("response Issuer does not match the IDP metadata (expected %q)", metadata.EntityID))
		}

		if response.Status.StatusCode.Value != StatusSuccess {
			return nil, StatusErrorFromStatus(response.Status)
		}
	}

	encryptedAssertionEls, err := findChildren(responseEl, "urn:oasis:names:tc:SAML:2.0:assertion", "EncryptedAssertion")
	if err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	assertionEls, receivedAssertionEls, err := receivedChildren(responseEl, receivedEl, samlAssertionNamespace, "Assertion")
	if err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	// Nothing has authenticated a Response whose assertions still need a signature: neither a signature of its own
	// nor one of an ArtifactResponse around it. Each of its assertions would be decrypted, which is an RSA
	// decryption, and have its signature verified, all for a message that anyone can send. A Response carries one
	// assertion in practice, and only the first that is valid is returned, so one with more is refused before any
	// of them is looked at. SAMLProf §4.1.4.2 allows more, but other implementations refuse them unsigned too, and
	// an assertion beside the one that is signed is a way to wrap a signature.
	if signatureRequirement == signatureRequired {
		if n := len(encryptedAssertionEls) + len(assertionEls); n > 1 {
			return nil, responseFailure(ErrInvalidResponse, fmt.Errorf("an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not %d", n))
		}
	}

	// The signature of the Response, or of the ArtifactResponse that holds it, has now verified if no signature
	// is required of the assertions, and responseEl is then the content that it covers. Only then does a signature
	// cover the EncryptedAssertions in it, as that of an assertion is inside the ciphertext.
	covered := signatureRequirement == signatureNotRequired

	var (
		errs       []error
		assertions []Assertion
	)

	for _, encryptedAssertionEl := range encryptedAssertionEls {
		assertion, err := sp.parseEncryptedAssertion(ctx, encryptedAssertionEl, possibleRequestIDs, now, signatureRequirement, covered)
		if err == nil {
			err = sp.validateAuthentication(ctx, assertion, now)
		}

		if err != nil {
			errs = append(errs, err)
			continue
		}

		assertions = append(assertions, *assertion)
	}

	for i, assertionEl := range assertionEls {
		assertion, err := sp.parseAssertion(ctx, assertionEl, receivedAssertionEls[i], possibleRequestIDs, now, signatureRequirement)
		if err == nil {
			err = sp.validateAuthentication(ctx, assertion, now)
		}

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

		return nil, responseFailure(ErrInvalidResponse, errors.New("expected at least one valid Assertion, none found"))
	}

	// if we have at least one assertion, return the first one. It is almost universally true that valid responses
	// contain only one assertion. This is less that fully correct, but we didn't realize that there could be more
	// than one assertion at the time of establishing the public interface of ParseXMLResponse(), so for compatibility
	// we return the first one.
	assertion := &assertions[0]

	// Only the assertion that is returned is used. A replay of it is refused, and not passed over for another one in
	// the same Response, as the Response has then been used.
	if err := sp.checkReplay(ctx, assertion); err != nil {
		return nil, replayFailure(err)
	}

	return assertion, nil
}

func (sp *ServiceProvider) validateRequestID(ctx context.Context, response Response, possibleRequestIDs []string) error {
	if sp.Config.GetValidateRequestID(ctx) != nil {
		return responseFailure(ErrInResponseToMismatch, sp.Config.GetValidateRequestID(ctx)(response, possibleRequestIDs))
	}

	requestIDvalid := false
	if sp.Config.GetAllowIDPInitiated(ctx) && response.InResponseTo == "" {
		requestIDvalid = true
	} else {
		for _, possibleRequestID := range possibleRequestIDs {
			if response.InResponseTo == possibleRequestID {
				requestIDvalid = true
			}
		}
	}

	if !requestIDvalid {
		return responseFailure(ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match any of the possible request IDs (expected %v)", possibleRequestIDs))
	}

	return nil
}

// parseEncryptedAssertion decrypts and parses the assertion of encryptedAssertionEl. With covered a signature that
// verified covers encryptedAssertionEl: that of the Response it is in, or of the ArtifactResponse that holds the
// Response. Otherwise only a block cipher in GCM mode is decrypted, as the signature of the assertion is inside the
// ciphertext and can only be verified once it is decrypted.
func (sp *ServiceProvider) parseEncryptedAssertion(ctx context.Context, encryptedAssertionEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement, covered bool) (*Assertion, error) {
	assertionEl, err := sp.decryptAssertion(ctx, encryptedAssertionEl, covered)
	if err != nil {
		return nil, err
	}

	return sp.parseAssertion(ctx, assertionEl, assertionEl, possibleRequestIDs, now, signatureRequirement)
}

// decryptAssertion returns the Assertion that encryptedAssertionEl holds, with covered as parseEncryptedAssertion
// describes it.
func (sp *ServiceProvider) decryptAssertion(ctx context.Context, encryptedAssertionEl *etree.Element, covered bool) (*etree.Element, error) {
	decrypter, err := sp.elementDecrypter(ctx, covered)
	if err != nil {
		return nil, responseFailure(ErrServerError, err)
	}

	// An EncryptedAssertion holds an Assertion (SAMLCore §2.3.4). Another element is refused as decryptElement
	// describes, which for CBC is with the error of a ciphertext whose padding is not valid.
	assertionEl, err := decrypter.decryptElement(encryptedAssertionEl, "Assertion")
	if err != nil {
		return nil, responseFailure(ErrDecryptionFailed, fmt.Errorf("failed to decrypt EncryptedAssertion: %w", err))
	}

	return assertionEl, nil
}

// encryptionPolicy returns the algorithms the service provider decrypts with, or an error if it is configured with
// an algorithm that is not supported. No key wrap is allowed, as the service provider decrypts with an RSA key and
// doesn't agree keys with ECDH-ES.
func (sp *ServiceProvider) encryptionPolicy(ctx context.Context) (*encryptionPolicy, error) {
	policy, err := newEncryptionPolicy("ServiceProviderConfig", true, sp.Config.GetContentEncryptionMethods(ctx), sp.Config.GetKeyTransportMethods(ctx), sp.Config.GetKeyTransportDigestMethods(ctx), nil)
	if err != nil {
		return nil, err
	}

	policy.keyWraps = nil

	return policy, nil
}

// CheckEncryptionKeys returns an error unless EncryptionCertificate, EncryptionKey and DecryptionKeys are valid: each
// certificate has its private key and the other way round, the key is an RSA key of at least 2048 bits (SAML2Int
// SDP-MD06), the private key is that of the certificate, and the certificate allows key encipherment if it has a key
// usage extension. The validity period of a certificate is not checked. There are no more than four DecryptionKeys.
// Certificate and Key are not checked when they are used for encryption, except that an RSA key longer than
// MaximumRSAKeySize is refused.
//
// A service provider with keys that are not valid decrypts nothing, and its Metadata has no encryption key, so that an
// identity provider might send it assertions in plaintext. An application should call this when it is configured.
func (sp *ServiceProvider) CheckEncryptionKeys(ctx context.Context) error {
	_, _, err := sp.encryptionKeys(ctx)

	return err
}

// encryptionKeys returns the key that the identity provider is to encrypt to, which is nil if there is none, and every
// key that the service provider decrypts with, that one first.
func (sp *ServiceProvider) encryptionKeys(ctx context.Context) (published *decryptionKey, keys []decryptionKey, err error) {
	return encryptionKeyConfig{
		owner:          "ServiceProviderConfig",
		certificate:    sp.Config.GetEncryptionCertificate(ctx),
		key:            sp.Config.GetEncryptionKey(ctx),
		decryptionKeys: sp.Config.GetDecryptionKeys(ctx),
		fallback:       func() (decryptionKey, bool) { return sp.signingKeyForDecryption(ctx) },
		rsaOnly:        true,
	}.keys()
}

// signingKeyForDecryption returns Certificate, which may be nil, and Key as a key to decrypt with, if Key can decrypt.
// xmlenc refuses one that is not an RSA key.
func (sp *ServiceProvider) signingKeyForDecryption(ctx context.Context) (decryptionKey, bool) {
	key, ok := sp.Config.GetKey(ctx).(crypto.Decrypter)
	if !ok || isNilPrivateKey(sp.Config.GetKey(ctx)) {
		return decryptionKey{}, false
	}

	return decryptionKey{certificate: sp.Config.GetCertificate(ctx), key: key}, true
}

// encryptionKeyDescriptor returns the KeyDescriptor which publishes the key that the identity provider is to encrypt
// to, with exactly the algorithms that are decrypted, if there is one. One that nothing can be decrypted with must not
// be published: decryption requires an RSA key, and valid keys and algorithms. Only the one key is published, and
// never one of DecryptionKeys, as a peer may encrypt to any that it finds (Metadata Interoperability Profile §2.6.1).
func (sp *ServiceProvider) encryptionKeyDescriptor(ctx context.Context) (KeyDescriptor, bool) {
	published, _, err := sp.encryptionKeys(ctx)
	if err != nil || published == nil || published.certificate == nil {
		return KeyDescriptor{}, false
	}

	if _, ok := published.certificate.PublicKey.(*rsa.PublicKey); !ok {
		return KeyDescriptor{}, false
	}

	policy, err := sp.encryptionPolicy(ctx)
	if err != nil {
		return KeyDescriptor{}, false
	}

	return KeyDescriptor{
		Use: "encryption",
		KeyInfo: KeyInfo{
			X509Data: X509Data{
				X509Certificates: []X509Certificate{
					{Data: base64.StdEncoding.EncodeToString(published.certificate.Raw)},
				},
			},
		},
		EncryptionMethods: policy.encryptionMethods(published.agreesKeys()),
	}, true
}

// elementDecrypter returns the decrypter of the elements which are encrypted to the service provider, with the key
// that its metadata publishes and then its DecryptionKeys. If the keys are not valid it decrypts with none of them. It
// only accepts the algorithms of its encryptionPolicy. With covered a signature that verified covers what is decrypted,
// or the caller has authenticated it otherwise; without it only a block cipher in GCM mode is decrypted (errata
// E93). The policy must be valid.
func (sp *ServiceProvider) elementDecrypter(ctx context.Context, covered bool) (elementDecrypter, error) {
	policy, err := sp.encryptionPolicy(ctx)
	if err != nil {
		return elementDecrypter{}, err
	}

	_, keys, err := sp.encryptionKeys(ctx)
	if err != nil {
		return elementDecrypter{}, err
	}

	return elementDecrypter{keys: keys, recipient: firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx))), policy: policy, uncovered: !covered}, nil
}

// parseAssertion verifies the signature of an assertion, if it has one, and then parses and validates the assertion.
// SAMLCore §2.3.3 has a signature that is present be verified, and the contents of an assertion whose signature is
// invalid not be relied on, and §5.3 has only an assertion without a signature inherit that of the message around it. So
// with signatureNotRequired, when the signature of the Response or ArtifactResponse covers assertionEl, a signature of
// its own may be absent but not invalid.
//
// receivedEl is the same assertion as it was received, which its signature is verified on (see receivedChildren).
func (sp *ServiceProvider) parseAssertion(ctx context.Context, assertionEl, receivedEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement) (*Assertion, error) {
	assertionEl, err := sp.verifyAssertion(ctx, assertionEl, receivedEl, signatureRequirement, func() ([]*x509.Certificate, error) { return sp.getIDPSigningCerts(ctx) })
	if err != nil {
		return nil, err
	}

	encrypted := hasEncryptedNameID(assertionEl)

	assertion, err := sp.openAssertion(ctx, assertionEl)
	if err != nil {
		return nil, err
	}

	if err := sp.validateAssertion(ctx, assertion, possibleRequestIDs, now); err != nil {
		return nil, err
	}

	if err := sp.validateNameIDPolicy(ctx, assertion, possibleRequestIDs, now, encrypted); err != nil {
		return nil, err
	}

	return assertion, nil
}

// hasEncryptedNameID returns whether the Subject of assertionEl, whose parts are not decrypted yet, has an EncryptedID.
func hasEncryptedNameID(assertionEl *etree.Element) bool {
	subjectEl, err := findChild(assertionEl, samlAssertionNamespace, "Subject")
	if err != nil || subjectEl == nil {
		return false
	}

	encryptedEl, err := findChild(subjectEl, samlAssertionNamespace, "EncryptedID")

	return err == nil && encryptedEl != nil
}

// validateNameIDPolicy checks that the identifier of an assertion which answers a request is as the NameIDPolicy of the
// request has it (SAMLCore §3.4.1.1, errata E15). encrypted is whether the assertion had it as an EncryptedID. It answers
// a request if a bearer confirmation that is valid, which is the only kind that the assertion is accepted for, is in
// response to one of possibleRequestIDs. The encrypted format asks for an EncryptedID as EncryptNameID does, and says
// nothing of the format of the identifier that is encrypted.
func (sp *ServiceProvider) validateNameIDPolicy(ctx context.Context, assertion *Assertion, possibleRequestIDs []string, now time.Time, encrypted bool) error {
	solicited := slices.ContainsFunc(assertion.Subject.SubjectConfirmations, func(confirmation SubjectConfirmation) bool {
		data := confirmation.SubjectConfirmationData

		return confirmation.Method == bearerSubjectConfirmationMethod && data != nil && data.InResponseTo != "" &&
			sp.validateBearerSubjectConfirmation(ctx, confirmation, possibleRequestIDs, now) == nil
	})
	if !solicited {
		return nil
	}

	if sp.Config.GetEncryptNameID(ctx) || sp.Config.GetAuthnNameIDFormat(ctx) == EncryptedNameIDFormat {
		if !encrypted && !sp.Config.GetAllowPlaintextNameID(ctx) {
			return responseFailure(ErrNameIDPolicyNotMet, errors.New("the assertion Subject has no EncryptedID, which was requested"))
		}

		return nil
	}

	format := sp.nameIDFormat(ctx)
	if format == "" || sp.Config.GetAllowOtherNameIDFormat(ctx) || assertion.Subject.NameID == nil {
		return nil
	}

	if assertion.Subject.NameID.Format != format {
		return responseFailure(ErrNameIDPolicyNotMet, fmt.Errorf("the Format of the NameID is %q and %q was requested", assertion.Subject.NameID.Format, format))
	}

	return nil
}

// verifyAssertion verifies the signature of an assertion as parseAssertion describes, and returns the assertion as a
// signature covers it. The signature is one of the role whose certificates roleCerts returns, as for
// verifySignatureOfRole.
func (sp *ServiceProvider) verifyAssertion(ctx context.Context, assertionEl, receivedEl *etree.Element, signatureRequirement signatureRequirement, roleCerts func() ([]*x509.Certificate, error)) (*etree.Element, error) {
	verifiedEl, err := sp.verifySignatureOfRole(ctx, receivedEl, roleCerts)

	switch {
	case signatureRequirement == signatureNotRequired && (err == nil || err == errSignatureElementNotPresent):
		// assertionEl is already from the content that a signature covers.
	case err != nil:
		return nil, err
	default:
		assertionEl = verifiedEl
	}

	return assertionEl, nil
}

// openAssertion decrypts the parts of an assertion that verifyAssertion returned, and parses it.
func (sp *ServiceProvider) openAssertion(ctx context.Context, assertionEl *etree.Element) (*Assertion, error) {
	// SAMLCore §6.2: an encrypted NameID or Attribute was encrypted before the assertion was signed, so it is
	// decrypted after the signature is verified, from the content that the signature covers. A signature that
	// verified now covers the whole of assertionEl: its own, or else that of the Response or ArtifactResponse, which
	// covers it directly or through the ciphertext of the EncryptedAssertion it was decrypted from. So every part is
	// covered, also one in CBC mode.
	if err := sp.decryptAssertionParts(ctx, assertionEl); err != nil {
		return nil, err
	}

	// parse the assertion we just validated.
	var assertion Assertion
	if err := unmarshalElement(assertionEl, &assertion); err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	return &assertion, nil
}

// decryptAssertionParts replaces each EncryptedID in the Subject of assertionEl and in its SubjectConfirmations
// with the NameID it holds (SAMLCore §2.2.4), and each EncryptedAttribute in its AttributeStatements with the
// Attribute it holds (SAMLCore §2.7.3.2), in the same place. The assertion that is parsed from it is then the
// same as one which was sent with them in plaintext. An EncryptedID which holds anything but a NameID isn't
// supported, and neither is a BaseID, see checkIdentifier.
//
// It must only be given an assertion that a verified signature covers, as parseAssertion does.
func (sp *ServiceProvider) decryptAssertionParts(ctx context.Context, assertionEl *etree.Element) error {
	subjectEls, err := findChildren(assertionEl, samlAssertionNamespace, "Subject")
	if err != nil {
		return responseFailure(ErrMalformedRequest, err)
	}

	// SAMLCore §2.3.3: the schema has no more than one. The identifiers of several would be read as that of the last.
	if len(subjectEls) > 1 {
		return responseFailure(ErrInvalidResponse, errors.New("the Assertion has more than one Subject"))
	}

	for _, subjectEl := range subjectEls {
		confirmationEls, err := findChildren(subjectEl, samlAssertionNamespace, "SubjectConfirmation")
		if err != nil {
			return responseFailure(ErrMalformedRequest, err)
		}

		for _, parentEl := range append([]*etree.Element{subjectEl}, confirmationEls...) {
			if err = checkIdentifier(parentEl); err != nil {
				return responseFailure(ErrInvalidResponse, err)
			}

			if err = sp.decryptChildElements(ctx, parentEl, "EncryptedID", "NameID"); err != nil {
				return err
			}
		}
	}

	statementEls, err := findChildren(assertionEl, samlAssertionNamespace, "AttributeStatement")
	if err != nil {
		return responseFailure(ErrMalformedRequest, err)
	}

	for _, statementEl := range statementEls {
		if err = sp.decryptChildElements(ctx, statementEl, "EncryptedAttribute", "Attribute"); err != nil {
			return err
		}
	}

	return nil
}

// checkIdentifier returns an error unless parentEl, a Subject or a SubjectConfirmation, has no more than one
// identifier, where the schema has an optional choice of one (SAMLCore §2.4.1, §2.4.1.1), and that isn't a BaseID. A
// BaseID has a type that an extension of SAML defines (§2.2.1), so what it identifies isn't known. It is refused,
// because an assertion about a principal that can't be told would otherwise look like one that identifies nobody,
// which is allowed.
func checkIdentifier(parentEl *etree.Element) error {
	var found []string

	for _, tag := range []string{"BaseID", "NameID", "EncryptedID"} {
		els, err := findChildren(parentEl, samlAssertionNamespace, tag)
		if err != nil {
			return err
		}

		for range els {
			found = append(found, tag)
		}
	}

	switch {
	case len(found) > 1:
		return fmt.Errorf("the %s has more than one identifier: %s", parentEl.Tag, strings.Join(found, ", "))
	case len(found) == 1 && found[0] == "BaseID":
		return fmt.Errorf("the %s is identified with a BaseID, which is not supported", parentEl.Tag)
	}

	return nil
}

// decryptChildElements replaces each child of parentEl which is the SAML encrypted element named encryptedTag with
// the element named tag that it holds. A parentEl with nothing to decrypt is accepted whether or not the
// encryptionPolicy is valid.
func (sp *ServiceProvider) decryptChildElements(ctx context.Context, parentEl *etree.Element, encryptedTag, tag string) error {
	encryptedEls, err := findChildren(parentEl, samlAssertionNamespace, encryptedTag)
	if err != nil || len(encryptedEls) == 0 {
		return responseFailure(ErrMalformedRequest, err)
	}

	decrypter, err := sp.elementDecrypter(ctx, true)
	if err != nil {
		return responseFailure(ErrServerError, err)
	}

	for _, encryptedEl := range encryptedEls {
		plainEl, err := decrypter.decryptElement(encryptedEl, tag)
		if err != nil {
			return responseFailure(ErrDecryptionFailed, fmt.Errorf("failed to decrypt %s: %w", encryptedTag, err))
		}

		index := encryptedEl.Index()
		parentEl.RemoveChildAt(index)
		parentEl.InsertChildAt(index, plainEl)
	}

	return nil
}

// DecryptNameID returns the NameID that an EncryptedID element holds (SAMLCore §2.2.4), decrypted with EncryptionKey, or
// Key if it is not set, or one of DecryptionKeys. It is for an EncryptedID that ParseResponse doesn't see, such as that of a LogoutRequest the identity provider sent
// (SAMLCore §3.7.1). The caller must first verify the signature of the message, and pass the EncryptedID of the
// content that the signature covers (SAMLCore §6.2, errata E93), as it is decrypted as one that is covered, also in
// CBC mode. Only the algorithms of ContentEncryptionMethods, KeyTransportMethods and KeyTransportDigestMethods are
// decrypted. The error may describe why decryption failed, and must not be sent to the peer.
func (sp *ServiceProvider) DecryptNameID(ctx context.Context, encryptedID *etree.Element) (*NameID, error) {
	if encryptedID == nil {
		return nil, errors.New("there is no EncryptedID")
	}

	decrypter, err := sp.elementDecrypter(ctx, true)
	if err != nil {
		return nil, err
	}

	return decrypter.decryptNameID(encryptedID)
}

// idpElementEncrypter returns the encrypter of elements to the identity provider: to the first key in its metadata
// that is for encryption, or else the first that is for any use, which it can encrypt to, with the algorithms
// negotiated from the EncryptionMethods of that key (SAMLProfiles §4.4.5, SAMLMeta §2.4.1.1). The key is an RSA
// key, which the key is transported to with RSA-OAEP, or an elliptic curve key on P-256, P-384 or P-521, with which
// a key is agreed by ECDH-ES.
func (sp *ServiceProvider) idpElementEncrypter(ctx context.Context) (*elementEncrypter, error) {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot encrypt to the identity provider without its metadata: %w", err)
	}

	var keyDescriptors []KeyDescriptor
	for _, descriptor := range metadata.IDPSSODescriptors {
		keyDescriptors = append(keyDescriptors, descriptor.KeyDescriptors...)
	}

	return encrypterTo(metadata.EntityID, keyDescriptors)
}

// encrypterTo is idpElementEncrypter for the keyDescriptors of a role of the identity provider with that entity ID.
func encrypterTo(entityID string, keyDescriptors []KeyDescriptor) (*elementEncrypter, error) {
	policy, err := newEncryptionPolicy("ServiceProviderConfig", false, nil, nil, nil, nil)
	if err != nil {
		return nil, err
	}

	for _, use := range []string{"encryption", ""} {
		for _, keyDescriptor := range keyDescriptors {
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
				return nil, fmt.Errorf("%s: %w", entityID, err)
			}

			return &elementEncrypter{certificate: cert, encrypter: encrypter, recipient: entityID}, nil
		}
	}

	return nil, fmt.Errorf("the identity provider %q has no encryption key in its metadata that can be encrypted to", entityID)
}

// validateAssertion checks that the conditions specified in assertion match
// the requirements to accept. If validation fails, it returns an error describing
// the failure. (The digital signature on the assertion is not checked -- this
// should be done before calling this function).
func (sp *ServiceProvider) validateAssertion(ctx context.Context, assertion *Assertion, possibleRequestIDs []string, now time.Time) error {
	if err := sp.validateAssertionIssue(ctx, assertion, now); err != nil {
		return err
	}

	if err := sp.validateSubjectConfirmations(ctx, assertion, possibleRequestIDs, now); err != nil {
		return err
	}

	return sp.validateConditions(ctx, assertion, now)
}

// validateAuthentication checks that the user authenticated in the way that RequestedAuthnContext asks for, and as recently
// as MaxAuthnAge or ForceAuthn does. An AuthnRequest need not be signed, and an unsolicited response has none, so the
// identity provider may never have been asked for either. One AuthnStatement must meet both, as an old authentication with
// a strong context and a recent one with a weak context are not a recent one with a strong context.
func (sp *ServiceProvider) validateAuthentication(ctx context.Context, assertion *Assertion, now time.Time) error {
	maxAge, limited := sp.maxAuthnAge(ctx)
	if !limited && sp.Config.GetRequestedAuthnContext(ctx) == nil {
		return nil
	}

	if len(assertion.AuthnStatements) == 0 {
		return responseFailure(ErrInvalidResponse, errors.New("the assertion has no AuthnStatement"))
	}

	var errs []error

	for _, statement := range assertion.AuthnStatements {
		err := sp.validateAuthnStatement(ctx, statement, maxAge, limited, now)
		if err == nil {
			return nil
		}

		errs = append(errs, err)
	}

	return errs[0]
}

// validateAuthnStatement is validateAuthentication for one AuthnStatement, whose age is only checked if limited is set.
func (sp *ServiceProvider) validateAuthnStatement(ctx context.Context, statement AuthnStatement, maxAge time.Duration, limited bool, now time.Time) error {
	if limited && sp.clockSkew(ctx).pastValidity(statement.AuthnInstant.Add(maxAge), now) {
		return responseFailure(ErrAuthnTooOld, fmt.Errorf("the user authenticated at %s, which is longer than %s ago", statement.AuthnInstant.Time, maxAge))
	}

	if sp.Config.GetRequestedAuthnContext(ctx) == nil {
		return nil
	}

	session, err := assertedSession(Session{CreateTime: statement.AuthnInstant.Time, Index: statement.SessionIndex}, statement.AuthnContext)
	if err != nil {
		return responseFailure(ErrAuthnContextMismatch, err)
	}

	enforcer := sp.Config.GetAuthnContextEnforcer(ctx)
	if enforcer == nil {
		enforcer = DefaultAuthnContextEnforcer{}
	}

	if err := enforcer.SatisfiesAuthnContext(ctx, sp.Metadata(ctx), sp.Config.GetRequestedAuthnContext(ctx), session); err != nil {
		return responseFailure(ErrAuthnContextMismatch, err)
	}

	return nil
}

// maxAuthnAge returns the longest time since the user authenticated that an assertion is accepted for, and whether there
// is any limit.
func (sp *ServiceProvider) maxAuthnAge(ctx context.Context) (maxAge time.Duration, limited bool) {
	switch {
	case sp.Config.GetMaxAuthnAge(ctx) != 0:
		return sp.Config.GetMaxAuthnAge(ctx), true
	case sp.Config.GetForceAuthn(ctx) != nil && *sp.Config.GetForceAuthn(ctx):
		return sp.maxIssueDelay(ctx), true
	default:
		return 0, false
	}
}

// validateAssertionIssue checks that the identity provider issued the assertion, and did so recently.
func (sp *ServiceProvider) validateAssertionIssue(ctx context.Context, assertion *Assertion, now time.Time) error {
	if err := sp.checkResponseInstant(ctx, "assertion", assertion.IssueInstant.Time, now); err != nil {
		return err
	}

	return sp.validateAssertionIssuer(ctx, assertion)
}

// validateAssertionIssuer checks that the identity provider issued the assertion.
func (sp *ServiceProvider) validateAssertionIssuer(ctx context.Context, assertion *Assertion) error {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return responseFailure(ErrServerError, err)
	}

	if assertion.Issuer.Value != metadata.EntityID {
		return responseFailure(ErrIssuerMismatch, fmt.Errorf("issuer is not %q", metadata.EntityID))
	}

	return nil
}

// validateConditions checks that the assertion is valid now, and for this service provider.
func (sp *ServiceProvider) validateConditions(ctx context.Context, assertion *Assertion, now time.Time) error {
	if assertion.Conditions != nil {
		if sp.clockSkew(ctx).beforeValidity(assertion.Conditions.NotBefore.Time, now) {
			return responseFailure(ErrResponseNotYetValid, errors.New("assertion Conditions is not yet valid"))
		}

		if sp.clockSkew(ctx).pastValidity(assertion.Conditions.NotOnOrAfter.Time, now) {
			return responseFailure(ErrResponseExpired, errors.New("assertion Conditions is expired"))
		}
	}

	return sp.validateAudienceRestriction(ctx, assertion)
}

func (sp *ServiceProvider) validateSubjectConfirmations(ctx context.Context, assertion *Assertion, possibleRequestIDs []string, now time.Time) error {
	if assertion.Subject == nil {
		return responseFailure(ErrInvalidResponse, errors.New("assertion Subject does not contain a bearer SubjectConfirmation"))
	}

	var failures confirmationErrors

	for _, subjectConfirmation := range assertion.Subject.SubjectConfirmations {
		if subjectConfirmation.Method != bearerSubjectConfirmationMethod {
			continue
		}

		err := sp.validateBearerSubjectConfirmation(ctx, subjectConfirmation, possibleRequestIDs, now)
		if err == nil {
			return nil
		}

		if !slices.ContainsFunc(failures, func(failure error) bool { return failure.Error() == err.Error() }) {
			failures = append(failures, err)
		}
	}

	if len(failures) == 0 {
		return responseFailure(ErrInvalidResponse, errors.New("assertion Subject does not contain a bearer SubjectConfirmation"))
	}

	return failures
}

func (sp *ServiceProvider) validateBearerSubjectConfirmation(ctx context.Context, subjectConfirmation SubjectConfirmation, possibleRequestIDs []string, now time.Time) error {
	data := subjectConfirmation.SubjectConfirmationData
	if data == nil {
		return responseFailure(ErrInvalidResponse, errors.New("assertion SubjectConfirmation does not contain SubjectConfirmationData"))
	}

	if !sp.Config.GetAllowIDPInitiated(ctx) || data.InResponseTo != "" {
		if !slices.Contains(possibleRequestIDs, data.InResponseTo) {
			return responseFailure(ErrInResponseToMismatch, fmt.Errorf("assertion SubjectConfirmation one of the possible request IDs (%v)", possibleRequestIDs))
		}
	}

	if data.Recipient != urlString(sp.Config.GetAcsURL(ctx)) {
		return responseFailure(ErrDestinationMismatch, fmt.Errorf("assertion SubjectConfirmation Recipient is not %s", urlString(sp.Config.GetAcsURL(ctx))))
	}

	if sp.clockSkew(ctx).pastValidity(data.NotOnOrAfter.Time, now) {
		return responseFailure(ErrResponseExpired, errors.New("assertion SubjectConfirmationData is expired"))
	}

	return nil
}

func (sp *ServiceProvider) validateAudienceRestriction(ctx context.Context, assertion *Assertion) error {
	if sp.Config.GetValidateAudienceRestriction(ctx) != nil {
		if err := sp.Config.GetValidateAudienceRestriction(ctx)(assertion); err != nil {
			return responseFailure(ErrAudienceMismatch, fmt.Errorf("audience restriction validation failed: %w", err))
		}

		return nil
	}

	if assertion.Conditions == nil || len(assertion.Conditions.AudienceRestrictions) == 0 {
		return responseFailure(ErrAudienceMismatch, errors.New("assertion Conditions does not contain an AudienceRestriction"))
	}

	audience := firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx)))

	for _, audienceRestriction := range assertion.Conditions.AudienceRestrictions {
		if !slices.ContainsFunc(audienceRestriction.Audiences, func(a Audience) bool { return a.Value == audience }) {
			return responseFailure(ErrAudienceMismatch, fmt.Errorf("assertion Conditions AudienceRestriction does not contain %q", audience))
		}
	}

	return nil
}

// signaturePolicy returns the algorithms the service provider accepts a signature with, and whether it requires
// exclusive canonicalization, or an error if it is configured with an algorithm it can't verify.
func (sp *ServiceProvider) signaturePolicy(ctx context.Context) (*signaturePolicy, error) {
	policy, err := newSignaturePolicy("ServiceProviderConfig", sp.Config.GetSignatureMethods(ctx), sp.Config.GetDigestMethods(ctx), sp.Config.GetRequireExclusiveCanonicalization(ctx))
	if err != nil {
		return nil, err
	}

	policy.ignoreCertificateValidityPeriod = sp.Config.GetIgnoreSigningCertificateValidityPeriod(ctx)
	policy.acceptDERSignatures = sp.Config.GetAcceptDERSignatures(ctx)
	policy.clock = sp.Config.GetClock(ctx)

	return policy, nil
}

// validateSignature returns nil iff the Signature embedded in the element is valid.
func (sp *ServiceProvider) validateSignature(ctx context.Context, el *etree.Element) error {
	_, err := sp.verifySignature(ctx, el)
	return err
}

// verifySignature checks the Signature embedded in the element and returns the content to use.
//
// That is what the signature covers rather than el, which can differ. For example, exclusive
// canonicalization omits unused namespace declarations, while encoding/xml matches attributes against
// xmlns:name. A SignatureVerifier doesn't return this content, so el is returned after it succeeds and
// unmarshalElement is left to remove those declarations.
func (sp *ServiceProvider) verifySignature(ctx context.Context, el *etree.Element) (*etree.Element, error) {
	return sp.verifySignatureOfRole(ctx, el, func() ([]*x509.Certificate, error) { return sp.getIDPSigningCerts(ctx) })
}

// verifySignatureOfRole is verifySignature for a role of the identity provider whose signing certificates in its metadata
// are what roleCerts returns. They are only used if no certificate or fingerprint is configured.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *ServiceProvider) verifySignatureOfRole(ctx context.Context, el *etree.Element, roleCerts func() ([]*x509.Certificate, error)) (*etree.Element, error) {
	sigEl, err := findChild(el, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return nil, responseFailure(ErrInvalidSignature, err)
	}

	if sigEl == nil {
		return nil, errSignatureElementNotPresent
	}

	// This is also for a certificate that is configured, as the entity ID and the endpoints are those of the metadata.
	if _, err = sp.CurrentIDPMetadata(ctx); err != nil {
		return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	var certs []*x509.Certificate
	if sp.Config.GetIDPCertificateFingerprint(ctx) == nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) == nil && sp.Config.GetIDPCertificate(ctx) == nil {
		certs, err = roleCerts()
		if err != nil {
			return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}
	}

	if sp.Config.GetIDPCertificateFingerprint(ctx) != nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) != nil && sp.Config.GetIDPCertificate(ctx) == nil {
		certs, err = sp.getCertBasedOnFingerprint(ctx, el)
		if err != nil {
			err = fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err)
			if errors.Is(err, ErrServerError) {
				return nil, err
			}

			return nil, responseFailure(ErrInvalidSignature, err)
		}
	}

	if sp.Config.GetIDPCertificateFingerprint(ctx) == nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) == nil && sp.Config.GetIDPCertificate(ctx) != nil {
		cert, err := parseCert(*sp.Config.GetIDPCertificate(ctx))
		if err != nil {
			return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}

		certs = append(certs, cert)
	}

	if len(certs) == 0 {
		return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: saml config not set up properly, specify either idp metadata url, fingerprints or actual certificate", el.Tag))
	}

	policy, err := sp.signaturePolicy(ctx)
	if err != nil {
		return nil, responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	validationContext, detached, err := signatureValidationContext(el, certs, policy)
	if err != nil {
		return nil, responseFailure(ErrInvalidSignature, err)
	}

	if sp.Config.GetSignatureVerifier(ctx) != nil {
		// A SignatureVerifier needn't hold the signature to the SAML profile as Validate does, so it is done here.
		if err := validationContext.CheckSignatureProfile(detached); err != nil {
			return nil, responseFailure(ErrInvalidSignature, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}

		// A SignatureVerifier may not look at the algorithms of the context, so they are held to here.
		if err := policy.acceptsSignatureAlgorithms(sigEl); err != nil {
			return nil, responseFailure(ErrInvalidSignature, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}

		if err := sp.Config.GetSignatureVerifier(ctx).VerifySignature(validationContext, detached); err != nil {
			return nil, responseFailure(ErrInvalidSignature, err)
		}

		return el, nil
	}

	verified, err := validationContext.Validate(detached)
	if err != nil {
		return nil, envelopedSignatureFailure(validationContext, detached, certs, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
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
	validationContext.IgnoreCertificateValidityPeriod = policy.ignoreCertificateValidityPeriod
	validationContext.AcceptDERSignatures = policy.acceptDERSignatures
	validationContext.Clock = dsig.NewFakeClockAt(clockTime(policy.clock))

	// Some messages have a KeyInfo with no certificate, such as one with an RSAKeyValue. Validate doesn't use the
	// KeyInfo, but a SignatureVerifier may, and one that expects a certificate there should fall back to the
	// trusted certificates instead.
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

	// A message may have any number of elements: SAMLCore §2.7.3.1 has no limit to the values of an Attribute, for
	// one. The copy made here takes time linear in the size of the message, as parsing it did, and dsig still limits
	// the elements of the SignedInfo, which it verifies before it canonicalizes the message.
	detached, err := etreeutils.NSDetatch(ctx.WithoutLimit(), el)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot validate signature on %s: %v", el.Tag, err)
	}

	return validationContext, detached, nil
}

// SignLogoutRequest adds the `Signature` element to the `LogoutRequest`. It replaces the one that is there, and signs
// with SignatureMethod, or the default for the type of Key if that is empty.
func (sp *ServiceProvider) SignLogoutRequest(ctx context.Context, req *LogoutRequest) error {
	signingContext, err := sp.messageSigningContext(ctx, req.Destination)
	if err != nil {
		return err
	}

	_, err = signMessageEnveloped(signingContext, req)

	return err
}

// MakeLogoutRequest is MakeSessionLogoutRequest for a NameID with the value nameID, the format of AuthnNameIDFormat and
// the entity IDs of both providers as its qualifiers if the format defines them, and for no session index. Such a
// request only ends the session if that is the NameID that the identity provider asserted, and if it doesn't need the
// index, which SAMLProf §4.4.4.1 requires. Use MakeSessionLogoutRequest if the assertion is at hand.
func (sp *ServiceProvider) MakeLogoutRequest(ctx context.Context, idpURL, nameID string) (*LogoutRequest, error) {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	identifier := NameID{Format: sp.nameIDFormat(ctx), Value: nameID}
	if nameIDFormatDefinesQualifiers(identifier.Format) {
		identifier.NameQualifier = metadata.EntityID
		identifier.SPNameQualifier = firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx)))
	}

	return sp.MakeSessionLogoutRequest(ctx, idpURL, identifier)
}

// MakeSessionLogoutRequest produces a new LogoutRequest object for idpURL, the Location of a SingleLogoutService of the
// identity provider. The nameID must be the one of the assertion that the session was made from, with all of its
// attributes, and sessionIndexes those of its AuthnStatements, of which there must be at least one (SAMLProf §4.4.4.1).
// With EncryptNameID it identifies the principal with an EncryptedID in place of the NameID. It is signed if the service
// provider has a Key, with SignatureMethod or the default for the key. It returns an error that wraps ErrInsecureEndpoint
// if idpURL is not https, unless AllowInsecureIdentityProviderEndpoints is set.
func (sp *ServiceProvider) MakeSessionLogoutRequest(ctx context.Context, idpURL string, nameID NameID, sessionIndexes ...string) (*LogoutRequest, error) {
	if err := sp.checkIDPEndpoint(ctx, idpURL); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	req := LogoutRequest{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		IssueInstant: RelaxedTime{Time: sp.now(ctx)},
		Version:      "2.0",
		Destination:  idpURL,
		Issuer: &Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx))),
		},
		NameID: &nameID,
	}

	for _, index := range sessionIndexes {
		req.SessionIndexes = append(req.SessionIndexes, SessionIndex{Value: index})
	}

	// SAMLCore §6.2: the NameID is encrypted first, and the signature is then calculated over the message
	// which contains the EncryptedID.
	if sp.Config.GetEncryptNameID(ctx) {
		encrypter, err := sp.idpElementEncrypter(ctx)
		if err != nil {
			return nil, err
		}

		if req.EncryptedID, err = encrypter.encryptNameID(req.NameID); err != nil {
			return nil, fmt.Errorf("cannot encrypt the NameID: %w", err)
		}

		req.NameID = nil
	}

	if sp.signsLogoutMessages(ctx) {
		if err := sp.SignLogoutRequest(ctx, &req); err != nil {
			return nil, err
		}
	} else if err := checkXMLCharacters(req.Element()); err != nil {
		return nil, err
	}

	return &req, nil
}

// MakeRedirectLogoutRequest creates a SAML authentication request using
// the HTTP-Redirect binding. It returns a URL that we will redirect the user to
// in order to start the auth process.
func (sp *ServiceProvider) MakeRedirectLogoutRequest(ctx context.Context, nameID, relayState string) (*url.URL, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	location := sp.GetSLOBindingLocation(ctx, HTTPRedirectBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleLogoutService", HTTPRedirectBinding)
	}

	req, err := sp.MakeLogoutRequest(ctx, location, nameID)
	if err != nil {
		return nil, err
	}

	return req.Redirect(ctx, relayState, sp)
}

// Redirect returns a URL suitable for using the redirect binding with the request, which is signed in
// the query if the service provider has a Key, with SignatureMethod or the default for the key.
// It returns an error that matches ErrRelayStateTooLong for a relayState that CheckRelayState refuses.
func (r *LogoutRequest) Redirect(ctx context.Context, relayState string, sp *ServiceProvider) (*url.URL, error) {
	if err := sp.CheckRelayState(ctx, relayState); err != nil {
		return nil, err
	}

	// SAMLBind §3.4.4.1 requires any signature on the message to be removed, as it is signed in the query.
	unsigned := *r
	unsigned.Signature = nil

	return logoutRedirectURL(ctx, r.Destination, "SAMLRequest", unsigned.Element(), relayState, sp)
}

// MakePostLogoutRequest creates a SAML authentication request using
// the HTTP-POST binding. It returns HTML text representing an HTML form that
// can be sent presented to a browser to initiate the logout process.
func (sp *ServiceProvider) MakePostLogoutRequest(ctx context.Context, nameID, relayState string) ([]byte, error) {
	if err := sp.CheckRelayState(ctx, relayState); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	location := sp.GetSLOBindingLocation(ctx, HTTPPostBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleLogoutService", HTTPPostBinding)
	}

	req, err := sp.MakeLogoutRequest(ctx, location, nameID)
	if err != nil {
		return nil, err
	}

	return req.Post(relayState), nil
}

// Post returns an HTML form suitable for using the HTTP-POST binding with the request. It is for the body of a page, which
// SAMLBind §3.5.4 requires to be XHTML. The caller must check relayState with ServiceProvider.CheckRelayState.
func (r *LogoutRequest) Post(relayState string) []byte {
	return r.PostWithNonce(relayState, "")
}

// PostWithNonce is like Post, and puts nonce on the script that submits the form, for a page with a
// Content-Security-Policy that allows scripts by nonce. There is no nonce attribute if it is empty.
func (r *LogoutRequest) PostWithNonce(relayState, nonce string) []byte {
	return postMessageForm("SAMLRequest", r.Destination, r.Element(), relayState, nonce)
}

// MakeLogoutResponse produces a new LogoutResponse object for idpURL and logoutRequestID. It returns an error that wraps
// ErrInsecureEndpoint if idpURL is not https, unless AllowInsecureIdentityProviderEndpoints is set.
func (sp *ServiceProvider) MakeLogoutResponse(ctx context.Context, idpURL, logoutRequestID string) (*LogoutResponse, error) {
	if err := sp.checkIDPEndpoint(ctx, idpURL); err != nil {
		return nil, err
	}

	response := sp.newLogoutResponse(ctx, idpURL, logoutRequestID, Status{StatusCode: StatusCode{Value: StatusSuccess}})

	if sp.signsLogoutMessages(ctx) {
		if err := sp.SignLogoutResponse(ctx, response); err != nil {
			return nil, err
		}
	} else if err := checkXMLCharacters(response.Element()); err != nil {
		return nil, err
	}

	return response, nil
}

// MakeRedirectLogoutResponse creates a SAML LogoutResponse using
// the HTTP-Redirect binding. It returns a URL that we will redirect the user to
// for LogoutResponse.
func (sp *ServiceProvider) MakeRedirectLogoutResponse(ctx context.Context, logoutRequestID, relayState string) (*url.URL, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	_, location := sp.logoutResponseEndpoint(ctx, HTTPRedirectBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleLogoutService", HTTPRedirectBinding)
	}

	resp, err := sp.MakeLogoutResponse(ctx, location, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return resp.Redirect(ctx, relayState, sp)
}

// Redirect returns a URL suitable for using the redirect binding with the LogoutResponse, which is
// signed in the query if the service provider has a Key, with SignatureMethod or the default for the key.
func (r *LogoutResponse) Redirect(ctx context.Context, relayState string, sp *ServiceProvider) (*url.URL, error) {
	// SAMLBind §3.4.4.1 requires any signature on the message to be removed, as it is signed in the query.
	unsigned := *r
	unsigned.Signature = nil

	return logoutRedirectURL(ctx, r.Destination, "SAMLResponse", unsigned.Element(), relayState, sp)
}

// MakePostLogoutResponse creates a SAML LogoutResponse using
// the HTTP-POST binding. It returns HTML text representing an HTML form that
// can be sent presented to a browser for LogoutResponse.
func (sp *ServiceProvider) MakePostLogoutResponse(ctx context.Context, logoutRequestID, relayState string) ([]byte, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	_, location := sp.logoutResponseEndpoint(ctx, HTTPPostBinding)
	if location == "" {
		return nil, sp.noIDPEndpoint(ctx, "SingleLogoutService", HTTPPostBinding)
	}

	resp, err := sp.MakeLogoutResponse(ctx, location, logoutRequestID)
	if err != nil {
		return nil, err
	}

	return resp.Post(relayState), nil
}

// Post returns an HTML form suitable for using the HTTP-POST binding with the LogoutResponse. It is for the body of a page,
// which SAMLBind §3.5.4 requires to be XHTML.
func (r *LogoutResponse) Post(relayState string) []byte {
	return r.PostWithNonce(relayState, "")
}

// PostWithNonce is like Post, and puts nonce on the script that submits the form, for a page with a
// Content-Security-Policy that allows scripts by nonce. There is no nonce attribute if it is empty.
func (r *LogoutResponse) PostWithNonce(relayState, nonce string) []byte {
	return postMessageForm("SAMLResponse", r.Destination, r.Element(), relayState, nonce)
}

// SignLogoutResponse adds the `Signature` element to the `LogoutResponse`. It replaces the one that is there, and signs
// with SignatureMethod, or the default for the type of Key if that is empty.
func (sp *ServiceProvider) SignLogoutResponse(ctx context.Context, resp *LogoutResponse) error {
	signingContext, err := sp.messageSigningContext(ctx, resp.Destination)
	if err != nil {
		return err
	}

	_, err = signMessageEnveloped(signingContext, resp)

	return err
}

// nameIDPolicy returns the NameIDPolicy of an authentication request. AllowCreate SHOULD be true unless it means something
// to the service provider, and MUST NOT be used with the transient format (SAMLCore §3.4.1.1, errata E14).
func (sp *ServiceProvider) nameIDPolicy(ctx context.Context) *NameIDPolicy {
	format := sp.nameIDFormat(ctx)
	if sp.Config.GetEncryptNameID(ctx) {
		format = string(EncryptedNameIDFormat)
	}

	policy := &NameIDPolicy{}
	if format != "" {
		policy.Format = &format
	}

	if format != string(TransientNameIDFormat) {
		allowCreate := true
		policy.AllowCreate = &allowCreate
	}

	return policy
}

// nameIDFormat returns AuthnNameIDFormat, or "" for the unspecified format, which is what leaving out the Format means.
func (sp *ServiceProvider) nameIDFormat(ctx context.Context) string {
	if sp.Config.GetAuthnNameIDFormat(ctx) == UnspecifiedNameIDFormat {
		return ""
	}

	return string(sp.Config.GetAuthnNameIDFormat(ctx))
}

// ValidateLogoutResponseRequest validates the LogoutResponse content from the request. See
// ValidateLogoutResponseForm for possibleRequestIDs, and for ErrPartialLogout, which a valid response may return.
func (sp *ServiceProvider) ValidateLogoutResponseRequest(req *http.Request, possibleRequestIDs []string) error {
	ctx := req.Context()

	parameters, err := redirectParameters(req.URL.RawQuery)
	if err != nil {
		return &InvalidResponseError{Now: sp.now(ctx), PrivateErr: responseFailure(ErrMalformedRequest, err)}
	}

	if parameters["SAMLResponse"] != "" {
		return sp.ValidateLogoutResponseRedirect(ctx, req.URL, possibleRequestIDs)
	}

	if err = req.ParseForm(); err != nil {
		return &InvalidResponseError{Now: sp.now(ctx), PrivateErr: responseFailure(ErrMalformedRequest, fmt.Errorf("unable to parse form: %w", err))}
	}

	return sp.validateLogoutResponseForm(ctx, req.PostForm, possibleRequestIDs)
}

// ValidateLogoutResponseForm returns a nil error if the logout response is valid and everything was logged out. It returns
// ErrPartialLogout, which is not an InvalidResponseError, if the response is valid but the identity provider could not log
// the user out of every other service provider (SAMLCore §3.7.3.2). The request has then been answered, so stop accepting its
// ID, and tell the user that they may still be logged in elsewhere. It is for the HTTP-POST binding. Use
// ValidateLogoutResponseRequest for one that may be on the HTTP-POST-SimpleSign binding, whose signature is in other
// fields of the form.
//
// The response must be in response to one of possibleRequestIDs, which are the IDs of the requests the
// caller has sent and not yet received a response to. Use MakeLogoutRequest to obtain the ID of a
// request, then send it with its Redirect or Post method. A caller should stop accepting an ID once it
// has been used, or a response can be replayed until it expires.
func (sp *ServiceProvider) ValidateLogoutResponseForm(ctx context.Context, postFormData string, possibleRequestIDs []string) error {
	return sp.validateLogoutResponseForm(ctx, url.Values{"SAMLResponse": {postFormData}}, possibleRequestIDs)
}

// validateLogoutResponseForm validates the logout response in the form, which is on the HTTP-POST-SimpleSign binding if
// it has a signature there, and otherwise on the HTTP-POST binding.
func (sp *ServiceProvider) validateLogoutResponseForm(ctx context.Context, form url.Values, possibleRequestIDs []string) error {
	retErr := &InvalidResponseError{
		Now: sp.now(ctx),
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("unable to parse base64: %w", err))
		return retErr
	}

	retErr.Response = string(rawResponseBuf)

	// TODO(ross): add test case for this (SLO does not have tests right now).
	if err := xmlrv.Validate(rawResponseBuf); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("response contains invalid XML: %w", err))
		return retErr
	}

	responseEl, err := rootElement(rawResponseBuf)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	sp, err = sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", responseEl.Tag, err))
		return retErr
	}

	detached := detachedSignature{simple: readSimpleSignature(form), message: rawResponseBuf, relayState: form.Get("RelayState")}
	if detached.present() {
		if err = sp.verifyDetachedSignature(ctx, detached, "SAMLResponse"); err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	verifiedEl, err := sp.verifySignature(ctx, responseEl)

	switch {
	case err == nil:
	case err == errSignatureElementNotPresent && (detached.present() || sp.Config.GetAllowUnsignedLogoutResponse(ctx)):
		// The signature in the form covers the whole message.
		verifiedEl = responseEl
	default:
		retErr.PrivateErr = err
		return retErr
	}

	var resp LogoutResponse
	if err := unmarshalElement(verifiedEl, &resp); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	if err = sp.validateLogoutResponse(ctx, &resp, possibleRequestIDs); err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	return partialLogout(&resp)
}

// ValidateLogoutResponseRedirect returns a nil error if the logout response in the query of the URL
// is valid. The URL must be as it was received, because the signature covers the query as it was sent.
// See ValidateLogoutResponseForm for possibleRequestIDs, and for ErrPartialLogout, which a valid response may return.
//
// The signature must be in the SigAlg and Signature parameters as SAMLBind §3.4.4.1 requires, or else
// embedded in the message, which that section does not allow but some identity providers send.
//
// URL Binding appears to be gzip / flate encoded
// See https://www.oasis-open.org/committees/download.php/20645/sstc-saml-tech-overview-2%200-draft-10.pdf  6.6.
func (sp *ServiceProvider) ValidateLogoutResponseRedirect(ctx context.Context, u *url.URL, possibleRequestIDs []string) error {
	retErr := &InvalidResponseError{
		Now: sp.now(ctx),
	}

	parameters, err := redirectParameters(u.RawQuery)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	sp, err = sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrServerError, fmt.Errorf("cannot validate signature: %w", err))
		return retErr
	}

	_, hasSignature := parameters["Signature"]
	_, hasAlgorithm := parameters["SigAlg"]

	signedInQuery := hasSignature || hasAlgorithm
	if signedInQuery {
		if err = sp.verifyDetachedSignature(ctx, detachedSignature{redirectQuery: u.RawQuery}, "SAMLResponse"); err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	queryParameterData, err := url.QueryUnescape(parameters["SAMLResponse"])
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("unable to parse SAMLResponse: %w", err))
		return retErr
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(queryParameterData)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, fmt.Errorf("unable to parse base64: %w", err))
		return retErr
	}

	retErr.Response = string(rawResponseBuf)

	gr, err := io.ReadAll(newSaferFlateReader(bytes.NewBuffer(rawResponseBuf)))
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	if err := xmlrv.Validate(gr); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	verifiedEl, err := rootElement(gr)
	if err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	// A signature in the query covers the whole message, so all of it is verified content.
	if !signedInQuery {
		if verifiedEl, err = sp.verifyLogoutResponseSignature(ctx, verifiedEl); err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	var resp LogoutResponse
	if err := unmarshalElement(verifiedEl, &resp); err != nil {
		retErr.PrivateErr = responseFailure(ErrMalformedRequest, err)
		return retErr
	}

	if err = sp.validateLogoutResponse(ctx, &resp, possibleRequestIDs); err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	return partialLogout(&resp)
}

// verifyLogoutResponseSignature returns the content that the signature embedded in a LogoutResponse covers, or all of el
// if it has none and AllowUnsignedLogoutResponse is set.
func (sp *ServiceProvider) verifyLogoutResponseSignature(ctx context.Context, el *etree.Element) (*etree.Element, error) {
	signedEl, err := sp.verifySignature(ctx, el)
	if err == errSignatureElementNotPresent && sp.Config.GetAllowUnsignedLogoutResponse(ctx) {
		return el, nil
	}

	return signedEl, err
}

// rootElement parses buf, which xmlrv must have validated, and returns its root element. The parser and xmlrv both
// accept a document that has none, such as an empty one or only a comment, which is refused here.
func rootElement(buf []byte) (*etree.Element, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(buf); err != nil {
		return nil, err
	}

	if doc.Root() == nil {
		return nil, errors.New("invalid xml: no root")
	}

	return doc.Root(), nil
}

// detachedSigningCertificates returns the certificates which can verify a detachedSignature. A fingerprint
// selects from the certificates in the metadata, because a query has no certificate and the KeyInfo of a
// form, which is optional, is not read.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *ServiceProvider) detachedSigningCertificates(ctx context.Context) ([]*x509.Certificate, error) {
	hasFingerprint := sp.Config.GetIDPCertificateFingerprint(ctx) != nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) != nil

	if _, err := sp.CurrentIDPMetadata(ctx); err != nil {
		return nil, fmt.Errorf("cannot validate signature: %w", err)
	}

	switch {
	case sp.Config.GetIDPCertificate(ctx) != nil && sp.Config.GetIDPCertificateFingerprint(ctx) == nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) == nil:
		certificate, err := parseCert(*sp.Config.GetIDPCertificate(ctx))
		if err != nil {
			return nil, fmt.Errorf("cannot validate signature: %w", err)
		}

		return []*x509.Certificate{certificate}, nil
	case sp.Config.GetIDPCertificate(ctx) == nil && sp.Config.GetIDPCertificateFingerprint(ctx) == nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) == nil:
		return sp.getIDPSigningCerts(ctx)
	case sp.Config.GetIDPCertificate(ctx) == nil && hasFingerprint:
		certificates, err := sp.getIDPSigningCerts(ctx)
		if err != nil {
			return nil, err
		}

		matching := make([]*x509.Certificate, 0, len(certificates))
		for _, certificate := range certificates {
			value, err := fingerprint(certificate, *sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx))
			if err != nil {
				return nil, fmt.Errorf("cannot validate signature: %w", err)
			}

			if value == *sp.Config.GetIDPCertificateFingerprint(ctx) {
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

// partialLogout returns ErrPartialLogout if resp, which is valid, says that another session participant may still be logged
// in (SAMLCore §3.7.3.2), and otherwise nil.
func partialLogout(resp *LogoutResponse) error {
	if code := resp.Status.StatusCode.StatusCode; code != nil && code.Value == StatusPartialLogout {
		return ErrPartialLogout
	}

	return nil
}

// validateLogoutResponse validates the LogoutResponse fields. Returns a nil error if the LogoutResponse is valid.
func (sp *ServiceProvider) validateLogoutResponse(ctx context.Context, resp *LogoutResponse, possibleRequestIDs []string) error {
	if resp.Destination != urlString(sp.Config.GetSloURL(ctx)) {
		return responseFailure(ErrDestinationMismatch, fmt.Errorf("`Destination` does not match SloURL (expected %q)", urlString(sp.Config.GetSloURL(ctx))))
	}

	if err := sp.checkResponseInstant(ctx, "response", resp.IssueInstant.Time, sp.now(ctx)); err != nil {
		return err
	}

	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return responseFailure(ErrServerError, err)
	}

	if resp.Issuer == nil || resp.Issuer.Value != metadata.EntityID {
		return responseFailure(ErrIssuerMismatch, fmt.Errorf("issuer does not match the IDP metadata (expected %q)", metadata.EntityID))
	}
	// Logout is always in response to a request, so unlike a Response there is no unsolicited form.
	if resp.InResponseTo == "" || !slices.Contains(possibleRequestIDs, resp.InResponseTo) {
		return responseFailure(ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match any of the possible request IDs (expected %v)", possibleRequestIDs))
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

// receivedChildren returns the children of coveredEl with the namespace and tag, and the same elements as they were
// received. coveredEl is receivedEl, or the content of it that a signature covers.
//
// A signature on a child has to be verified as it was received. Exclusive canonicalization, which the content that a
// signature covers is the output of, leaves out a namespace declaration that no name uses, but the signature of a child
// may cover one that is declared outside the child, with inclusive canonicalization or a PrefixList (Exclusive XML
// Canonicalization §3). Canonicalization keeps every element and their order, so the children match by position.
func receivedChildren(coveredEl, receivedEl *etree.Element, childNS, childTag string) (covered, received []*etree.Element, err error) {
	if covered, err = findChildren(coveredEl, childNS, childTag); err != nil {
		return nil, nil, err
	}

	if received, err = findChildren(receivedEl, childNS, childTag); err != nil {
		return nil, nil, err
	}

	if len(covered) != len(received) {
		return nil, nil, fmt.Errorf("the signature of the %s covers %d of its %d %s elements", receivedEl.Tag, len(covered), len(received), childTag)
	}

	return covered, received, nil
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

	doc := etreeutils.NewDocumentWithRoot(el.Copy())

	// Only what's in scope at el is copied, for the prefixes that el and its descendants use. A
	// declaration elsewhere in the document, or below el, must not change the namespace of anything
	// else. Those below el stay with their descendants, so a prefix may not be in scope here.
	for _, childEl := range append([]*etree.Element{el}, el.FindElements(".//*")...) {
		if childEl.Space == "xml" {
			continue
		}

		uri, err := ctx.LookupPrefix(childEl.Space)

		if _, undeclared := errors.AsType[etreeutils.ErrUndeclaredNSPrefix](err); undeclared {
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
	doc := etreeutils.NewDocument()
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
