// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/rsakey"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// ValidationContext is the signature validation context given to a SignatureVerifier. It is exported
// so that SignatureVerifier can be implemented outside of this module.
type ValidationContext = dsig.ValidationContext

// SignatureVerifier verifies a signature
//
// Can be implemented in order to override Provider's default way of verifying signatures. It is only given XML
// signatures: see DetachedSignatureVerifier for the others.
type SignatureVerifier interface {
	// VerifySignature returns what the signature in el covers, or an error unless the signature is valid. Nothing else of
	// el is used, so it must be what the digest was calculated over and not only el again, unless the verifier made sure
	// that the signature covers all of it. It is what the Validate method of validationContext returns, which a verifier
	// that adds a restriction to that can call. The element must be el itself or a copy, with the same name and ID, and
	// is otherwise refused, as another element in el may be signed for something else.
	VerifySignature(validationContext *ValidationContext, el *etree.Element) (*etree.Element, error)
}

// Provider implements SAML Service provider.
//
// In SAML, service providers delegate responsibility for identifying
// clients to an identity provider. If you are writing an application
// that uses passwords (or whatever) stored somewhere else, then you
// are service provider.
//
// See the example directory for an example of a web application using
// the service provider interface.
type Provider struct {
	// Store has the metadata of the identity provider, and what the service provider records. It is asked like Config,
	// and is required. Store is the implementation with a field for each.
	Store Storage

	// Config is asked for each setting whenever it is needed, with the context that the caller passed or that of the
	// request that is served, so one that depends on the context can configure each operation differently. It is
	// required. Config is the implementation with a field for each setting.
	Config Configurator

	// metadata is the metadata of the identity provider that an operation uses throughout, which withCurrentIDPMetadata
	// sets on the copy that it returns.
	metadata *saml.EntityDescriptor
}

// New returns a Provider with the store and the config.
func New(store Storage, config Configurator) *Provider {
	return &Provider{Store: store, Config: config}
}

// ClockSkew returns the clock skew that MaxClockSkew allows.
func (sp *Provider) clockSkew(ctx context.Context) timeutil.Skew {
	return timeutil.NewSkew(sp.Config.GetMaxClockSkew(ctx))
}

// now returns the time of the Clock.
func (sp *Provider) now(ctx context.Context) time.Time {
	return timeutil.Now(sp.Config.GetClock(ctx))
}

// maxIssueDelay returns MaxIssueDelay, or DefaultMaxIssueDelay if it is not set.
func (sp *Provider) maxIssueDelay(ctx context.Context) time.Duration {
	if sp.Config.GetMaxIssueDelay(ctx) == 0 {
		return saml.DefaultMaxIssueDelay
	}

	return sp.Config.GetMaxIssueDelay(ctx)
}

// Metadata returns the service provider metadata. It lists SignatureMethods and DigestMethods, or their defaults, as
// the algorithms that the service provider accepts.
func (sp *Provider) Metadata(ctx context.Context) *saml.EntityDescriptor {
	validDuration := saml.DefaultValidDuration
	if sp.Config.GetMetadataValidDuration(ctx) > 0 {
		validDuration = sp.Config.GetMetadataValidDuration(ctx)
	}

	authnRequestsSigned := sp.signsAuthnRequests(ctx)
	wantAssertionsSigned := true
	validUntil := saml.RelaxedTime{Time: sp.now(ctx).Add(validDuration)}

	var keyDescriptors []saml.KeyDescriptor

	// The signing key is first, as WSO2 Identity Server only imports the first key, and only if it is for signing.
	for _, certificate := range sp.publishedSigningCertificates(ctx) {
		keyDescriptors = append(keyDescriptors, saml.KeyDescriptor{
			Use: "signing",
			KeyInfo: saml.KeyInfo{
				X509Data: saml.X509Data{
					X509Certificates: []saml.X509Certificate{
						{Data: base64.StdEncoding.EncodeToString(certificate.Raw)},
					},
				},
			},
		})
	}

	if descriptor, ok := sp.encryptionKeyDescriptor(ctx); ok {
		keyDescriptors = append(keyDescriptors, descriptor)
	}

	sloEndpoints := make([]saml.Endpoint, len(sp.Config.GetLogoutBindings(ctx)))
	for i, binding := range sp.Config.GetLogoutBindings(ctx) {
		sloEndpoints[i] = saml.Endpoint{Binding: binding, Location: samlcore.UrlString(sp.Config.GetSloURL(ctx))}

		// A response over SOAP comes back on the connection of the request.
		if binding != saml.SOAPBinding {
			sloEndpoints[i].ResponseLocation = samlcore.UrlString(sp.Config.GetSloURL(ctx))
		}
	}

	var nameIDFormats []saml.NameIDFormat
	if sp.Config.GetAuthnNameIDFormat(ctx) != "" {
		nameIDFormats = append(nameIDFormats, sp.Config.GetAuthnNameIDFormat(ctx))
	}

	metadata := &saml.EntityDescriptor{
		EntityID:   samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))),
		ValidUntil: validUntil,

		SPSSODescriptors: []saml.SPSSODescriptor{
			{
				ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
				KeyDescriptors:             keyDescriptors,
				SingleLogoutServices:       sloEndpoints,
				NameIDFormats:              nameIDFormats,
				AuthnRequestsSigned:        &authnRequestsSigned,
				WantAssertionsSigned:       &wantAssertionsSigned,

				AssertionConsumerServices: sp.assertionConsumerServices(ctx),
			},
		},
	}

	// Metadata Profile for Algorithm Support §2.4. Nothing is listed when the lists can't be used, as every signed
	// message is then refused.
	if policy, err := sp.signaturePolicy(ctx); err == nil {
		samlcore.DescribeEntitySignaturePolicy(metadata, policy)

		// Leaving the smallest key size out would say that there is none.
		for i := range metadata.Extensions.SigningMethods {
			if method, ok := dsig.LookupSignatureMethod(metadata.Extensions.SigningMethods[i].Algorithm); ok {
				metadata.Extensions.SigningMethods[i].MinKeySize = sp.minimumSigningKeySize(ctx, method.PublicKeyAlgorithm)
			}
		}
	}

	return metadata
}

// publishedSigningCertificates returns the certificates that the metadata publishes for signing: Certificate, which is
// there even if SignatureMethod is empty, as an ArtifactResolve and logout messages are signed with its key all the same,
// and then AdditionalSigningCertificates, each once.
func (sp *Provider) publishedSigningCertificates(ctx context.Context) []*x509.Certificate {
	var published []*x509.Certificate

	if certificate := sp.Config.GetCertificate(ctx); certificate != nil && (sp.Config.GetSignatureMethod(ctx) != "" || !samlcore.IsNilPrivateKey(sp.Config.GetKey(ctx))) {
		published = append(published, certificate)
	}

	for _, certificate := range sp.Config.GetAdditionalSigningCertificates(ctx) {
		if certificate != nil && !slices.ContainsFunc(published, certificate.Equal) {
			published = append(published, certificate)
		}
	}

	return published
}

// assertionConsumerServices returns the endpoints that the metadata lists for responses.
func (sp *Provider) assertionConsumerServices(ctx context.Context) []saml.IndexedEndpoint {
	var endpoints []saml.IndexedEndpoint

	for i, binding := range assertionConsumerBindings {
		if sp.acceptsResponseOn(ctx, binding) {
			endpoints = append(endpoints, saml.IndexedEndpoint{Binding: binding, Location: samlcore.UrlString(sp.Config.GetAcsURL(ctx)), Index: i + 1})
		}
	}

	return endpoints
}

// acceptsResponseOn reports whether AssertionConsumerBindings has binding, which is one of assertionConsumerBindings.
func (sp *Provider) acceptsResponseOn(ctx context.Context, binding string) bool {
	accepted := sp.Config.GetAssertionConsumerBindings(ctx)

	return len(accepted) == 0 || slices.Contains(accepted, binding)
}

// CheckAssertionConsumerBindings returns an error if one of AssertionConsumerBindings is a binding that ParseResponse
// doesn't support. The metadata leaves such a one out. An application should call this when it is configured.
func (sp *Provider) CheckAssertionConsumerBindings(ctx context.Context) error {
	for _, binding := range sp.Config.GetAssertionConsumerBindings(ctx) {
		if !slices.Contains(assertionConsumerBindings, binding) {
			return fmt.Errorf("samlsp.Config.AssertionConsumerBindings has the binding %q, which responses are not received on", binding)
		}
	}

	return nil
}

// requestAcs has req name the AssertionConsumerService that receives the response on binding: by its location and
// binding, or by its index if RequestAcsByIndex is set. A request must not have both (SAMLCore §3.4.1).
func (sp *Provider) requestAcs(ctx context.Context, req *saml.AuthnRequest, binding string) error {
	if slices.Contains(assertionConsumerBindings, binding) && !sp.acceptsResponseOn(ctx, binding) {
		return fmt.Errorf("saml: samlsp.Config.AssertionConsumerBindings doesn't have the binding %q to request a response on", binding)
	}

	if !sp.Config.GetRequestAcsByIndex(ctx) {
		req.AssertionConsumerServiceURL, req.ProtocolBinding = samlcore.UrlString(sp.Config.GetAcsURL(ctx)), binding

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
func (sp *Provider) scriptNonce(r *http.Request) string {
	ctx := r.Context()

	if sp.Config.GetScriptNonce(ctx) == nil {
		return ""
	}

	return sp.Config.GetScriptNonce(ctx)(r)
}

// GetSSOBindingLocation returns URL for the IDP's Single Sign On Service binding
// of the specified type (HTTPRedirectBinding, HTTPPostBinding or HTTPPostSimpleSignBinding), or "" if there
// is none or CurrentIDPMetadata returns an error. One that is not https is passed over, unless
// AllowInsecureIdentityProviderEndpoints is set.
func (sp *Provider) GetSSOBindingLocation(ctx context.Context, binding string) string {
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
func (sp *Provider) GetArtifactBindingLocation(ctx context.Context, binding string) string {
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
func (sp *Provider) GetSLOBindingLocation(ctx context.Context, binding string) string {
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
func (sp *Provider) getIDPSigningCerts(ctx context.Context) ([]*x509.Certificate, error) {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	var keyDescriptors []saml.KeyDescriptor
	for _, descriptor := range metadata.IDPSSODescriptors {
		keyDescriptors = append(keyDescriptors, descriptor.KeyDescriptors...)
	}

	certs, err := samlcore.SigningCertsOf(keyDescriptors)
	if err == nil && len(certs) == 0 {
		err = errors.New("cannot find any signing certificate in the IDP SSO descriptor")
	}

	return certs, err
}

func (sp *Provider) getCertBasedOnFingerprint(ctx context.Context, el *etree.Element) ([]*x509.Certificate, error) {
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

	cert, err := samlcore.ParseCert(x509CertElCharData.Data)
	if err != nil {
		return nil, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err)
	}

	finP, err := fingerprint(cert, *sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx))
	if err != nil {
		return nil, responseFailure(saml.ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	if *sp.Config.GetIDPCertificateFingerprint(ctx) != finP {
		return nil, responseFailure(saml.ErrUntrustedCertificate, fmt.Errorf("cannot validate signature on %s: fingerprint mismatch", el.Tag))
	}

	return []*x509.Certificate{cert}, nil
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
// Key, HTTPClient must authenticate the service provider, such as with a TLS client certificate, which SAMLProf
// §4.1.4.4 and §5.4.1 allow in place of the signature. The samlidp.Provider of this package only accepts that when its
// SOAPRequesterAuthenticator does, such as a samlidp.TLSClientCertificateAuthenticator, and otherwise requires the
// signature.
func (sp *Provider) MakeArtifactResolveRequest(ctx context.Context, idpURL, artifactID string) (*saml.ArtifactResolve, error) {
	req := saml.ArtifactResolve{
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		IssueInstant: saml.RelaxedTime{Time: sp.now(ctx)},
		Version:      "2.0",
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))),
		},
		Destination: idpURL,
		Artifact:    artifactID,
	}

	if sp.Config.GetSignatureMethod(ctx) != "" || !samlcore.IsNilPrivateKey(sp.Config.GetKey(ctx)) {
		if err := sp.SignArtifactResolve(ctx, &req); err != nil {
			return nil, err
		}
	}

	return &req, nil
}

// MakeAuthenticationRequest produces a new AuthnRequest object to send to the idpURL that uses the specified binding
// (HTTPRedirectBinding, HTTPPostBinding or HTTPPostSimpleSignBinding). The response is requested on resultBinding. It
// returns an error that wraps ErrInsecureEndpoint if idpURL is not https, unless AllowInsecureIdentityProviderEndpoints
// is set.
func (sp *Provider) MakeAuthenticationRequest(ctx context.Context, idpURL string, binding string, resultBinding string) (*saml.AuthnRequest, error) {
	if err := sp.checkIDPEndpoint(ctx, idpURL); err != nil {
		return nil, err
	}

	req := saml.AuthnRequest{
		Destination:  idpURL,
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		IssueInstant: saml.RelaxedTime{Time: sp.now(ctx)},
		Version:      "2.0",
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))),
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
	if sp.signsAuthnRequests(ctx) && (binding == saml.HTTPPostBinding || binding == saml.HTTPPostSimpleSignBinding) {
		if err := sp.SignAuthnRequest(ctx, &req); err != nil {
			return nil, err
		}
	} else if err := samlcore.CheckXMLCharacters(req.Element()); err != nil {
		return nil, err
	}

	return &req, nil
}

// GetSigningContext returns the dsig.SigningContext that the service provider signs a message to the identity provider
// with, which has the algorithms that SignatureMethod describes.
func GetSigningContext(ctx context.Context, sp *Provider) (*dsig.SigningContext, error) {
	return sp.messageSigningContext(ctx, "")
}

// messageSigningContext returns a context which signs a message to the identity provider with SignatureMethod. If that
// is empty it signs with the first alg:SigningMethod and alg:DigestMethod in the metadata of the identity provider that
// Key can be used with, as the Metadata Profile for Algorithm Support §2.5 requires, or the default for the key if
// there is none. SHA-1 is not chosen this way, as §2.6 warns of metadata that has a peer step down to a weaker
// algorithm. The algorithms are those of the role that has an endpoint at destination, which a message is sent to, or
// of the first IDPSSODescriptor if none has.
func (sp *Provider) messageSigningContext(ctx context.Context, destination string) (*dsig.SigningContext, error) {
	return sp.signingContextOf(ctx, destination, "")
}

// signingContextOf is messageSigningContext for a message with the element name message, which says which role it is
// for if more than one kind of role has an endpoint at destination. See identityProviderRole.
func (sp *Provider) signingContextOf(ctx context.Context, destination, message string) (*dsig.SigningContext, error) {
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

	keys := []saml.SigningKey{{Certificate: sp.Config.GetCertificate(ctx)}}

	if _, method, ok := samlcore.NegotiateSigningKey(metadata.SigningMethods(role), keys); ok {
		if err = signingContext.SetSignatureMethod(method); err != nil {
			return nil, err
		}
	}

	for _, listed := range metadata.DigestMethods(role) {
		if slices.Contains(samlcore.NegotiatedDigestMethods, listed.Algorithm) {
			return signingContext, signingContext.SetDigestMethod(listed.Algorithm)
		}
	}

	return signingContext, nil
}

// signsAuthnRequests returns whether the service provider signs an AuthnRequest, which it does whenever it can, as
// SAMLCore §3.4.1 recommends, unless SendUnsignedAuthnRequests is set.
func (sp *Provider) signsAuthnRequests(ctx context.Context) bool {
	return !sp.Config.GetSendUnsignedAuthnRequests(ctx) && (sp.Config.GetSignatureMethod(ctx) != "" || !samlcore.IsNilPrivateKey(sp.Config.GetKey(ctx)))
}

// defaultSigningContext returns a context which signs with SignatureMethod, or the default for the key if that is
// empty.
func (sp *Provider) defaultSigningContext(ctx context.Context) (*dsig.SigningContext, error) {
	if sp.Config.GetSignatureMethod(ctx) != "" || samlcore.IsNilPrivateKey(sp.Config.GetKey(ctx)) {
		return sp.signingContextWith(ctx, sp.Config.GetSignatureMethod(ctx))
	}

	if method := dsig.DefaultSignatureMethod(sp.Config.GetKey(ctx).Public()); method != "" {
		return sp.signingContextWith(ctx, method)
	}

	// The identifiers of ML-DSA are experimental, so it is not a default, but the key has only one.
	if public, ok := sp.Config.GetKey(ctx).Public().(*mldsa.PublicKey); ok {
		return nil, fmt.Errorf("cannot sign: samlsp.Config.SignatureMethod must be set to %q to sign with the ML-DSA key of samlsp.Config.Key", dsig.MLDSASignatureMethod(public))
	}

	return nil, fmt.Errorf("cannot sign: samlsp.Config.Key is a %T, which is neither an RSA nor an ECDSA key", sp.Config.GetKey(ctx))
}

// signingContextWith returns a context which signs with Key and the signature method, and whose signatures have
// Certificate and then each of Intermediates in their KeyInfo.
func (sp *Provider) signingContextWith(ctx context.Context, signatureMethod string) (*dsig.SigningContext, error) {
	// A key that is a typed nil, such as the *rsa.PrivateKey of a failed parse, is not nil as an interface, and
	// panics when it is used.
	if samlcore.IsNilPrivateKey(sp.Config.GetKey(ctx)) {
		return nil, errors.New("cannot sign: samlsp.Config.Key is not set")
	}

	if sp.Config.GetCertificate(ctx) == nil {
		return nil, errors.New("cannot sign: samlsp.Config.Certificate is not set")
	}

	chain := make([][]byte, 0, 1+len(sp.Config.GetIntermediates(ctx)))

	chain = append(chain, sp.Config.GetCertificate(ctx).Raw)
	for i, cert := range sp.Config.GetIntermediates(ctx) {
		if cert == nil {
			return nil, fmt.Errorf("cannot sign: samlsp.Config.Intermediates[%d] is nil", i)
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

	signingContext.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(xmlutil.CanonicalizerPrefixList)
	if err := signingContext.SetSignatureMethod(signatureMethod); err != nil {
		return nil, err
	}

	return signingContext, nil
}

// SignArtifactResolve adds the `Signature` element to the `ArtifactResolve`. It signs with SignatureMethod, or the
// default for the type of Key if that is empty.
func (sp *Provider) SignArtifactResolve(ctx context.Context, req *saml.ArtifactResolve) error {
	signingContext, err := sp.messageSigningContext(ctx, req.Destination)
	if err != nil {
		return err
	}

	_, err = samlcore.SignMessageEnveloped(signingContext, req)

	return err
}

// SignAuthnRequest adds the `Signature` element to the `AuthnRequest`.
func (sp *Provider) SignAuthnRequest(ctx context.Context, req *saml.AuthnRequest) error {
	signingContext, err := sp.messageSigningContext(ctx, req.Destination)
	if err != nil {
		return err
	}

	_, err = samlcore.SignMessageEnveloped(signingContext, req)

	return err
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

// InvalidResponseError is the error produced by ParseResponse, and by the validation of a LogoutResponse, when it
// fails. The underlying error is in PrivateErr. Response is the response as it was known at the time validation failed.
// Now is the time that was used to validate time-dependent parts of the assertion.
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
//   - ErrVersionMismatch: it, or its assertion, is not of version 2.0.
//   - ErrSignatureRequired: there is no signature where one is required.
//   - ErrInvalidSignature: a signature is not valid. It may also match ErrCertificateNotCurrent, or
//     ErrUntrustedCertificate, which is only a hint.
//   - ErrDecryptionFailed: the assertion, or a part of it, can't be decrypted.
//   - ErrIssuerMismatch: it is from another identity provider, or its Issuer is not of the entity format, or is
//     missing where it is required.
//   - ErrDestinationMismatch: its Destination or Recipient is another one.
//   - ErrInResponseToMismatch: it is not the response to one of the requests that are possible.
//   - ErrResponseExpired and ErrResponseNotYetValid: it is too old, or from the future.
//   - ErrAudienceMismatch: the assertion is for another service provider.
//   - ErrAuthnContextMismatch: the user did not authenticate in the way that RequestedAuthnContext asks for.
//   - ErrAuthnTooOld: the user authenticated longer ago than MaxAuthnAge or ForceAuthn allows.
//   - ErrAssertedSessionExpired: the session at the identity provider is over.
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
	// PrivateErr is why the response is refused.
	PrivateErr error

	// Response is the message that was received, if it could be read. It must be kept as secret as a password, and not
	// be logged: an assertion in it may not have been used yet, and then still be accepted until it expires.
	Response string

	// Now is when the response was validated.
	Now time.Time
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
// is refused if that signature isn't valid, whatever else is signed. As the signature covers the whole message, with
// the RelayState, the assertions need not be signed themselves, but an XML signature that is present must be valid too.
// The keys are those for the HTTP-Redirect binding, and a KeyInfo field is ignored. A SignatureVerifier must be a
// DetachedSignatureVerifier for it.
//
// A response on a binding that isn't one of AssertionConsumerBindings is refused before anything is done with it.
func (sp *Provider) ParseResponse(req *http.Request, possibleRequestIDs []string) (*VerifiedAssertion, error) {
	artifactID := req.Form.Get("SAMLart")

	// Without the SimpleSign fields it may be on either, as both allow XML signatures (SimpleSign §2.4).
	bindings := []string{saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding}

	switch {
	case artifactID != "":
		bindings = []string{saml.HTTPArtifactBinding}
	case samlcore.ReadSimpleSignature(req.PostForm) != nil:
		bindings = []string{saml.HTTPPostSimpleSignBinding}
	}

	ctx := req.Context()

	if !slices.ContainsFunc(bindings, func(binding string) bool { return sp.acceptsResponseOn(ctx, binding) }) {
		return nil, &InvalidResponseError{
			Now:        sp.now(ctx),
			PrivateErr: responseFailure(saml.ErrInvalidResponse, fmt.Errorf("the response is on the binding %q, which is not one of samlsp.Config.AssertionConsumerBindings", bindings[0])),
		}
	}

	if artifactID != "" {
		return sp.handleArtifactRequest(req.Context(), artifactID, possibleRequestIDs)
	}

	return sp.parseResponseHTTP(req, possibleRequestIDs)
}

func (sp *Provider) handleArtifactRequest(ctx context.Context, artifactID string, possibleRequestIDs []string) (*VerifiedAssertion, error) {
	retErr := &InvalidResponseError{Now: sp.now(ctx)}

	// The copy of the service provider that is made next has the store for assertions as its ReplayStore.
	store := sp.artifactReplayStore(ctx)

	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrServerError, err)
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
		retErr.PrivateErr = responseFailure(saml.ErrServerError, fmt.Errorf("cannot generate artifact resolution request: %w", err))
		return nil, retErr
	}

	responseBody, err := sp.postSOAP(ctx, artifact.location, artifactResolveRequest.SoapRequest(), saml.ErrArtifactResolution)
	if err != nil {
		retErr.PrivateErr = fmt.Errorf("cannot resolve artifact: %w", err)
		return nil, retErr
	}

	assertion, err := sp.parseXMLArtifactResponse(ctx, responseBody, possibleRequestIDs, artifactResolveRequest.ID)
	if err != nil {
		return nil, err
	}

	return assertion, nil
}

func (sp *Provider) parseResponseHTTP(req *http.Request, possibleRequestIDs []string) (*VerifiedAssertion, error) {
	ctx := req.Context()

	retErr := &InvalidResponseError{
		Now: sp.now(ctx),
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(req.PostForm.Get("SAMLResponse"))
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, fmt.Errorf("cannot parse base64: %w", err))
		return nil, retErr
	}

	detached := samlcore.DetachedSignature{Simple: samlcore.ReadSimpleSignature(req.PostForm), Message: rawResponseBuf, RelayState: req.PostForm.Get("RelayState")}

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
// The Destination of the Response in it must be AcsURL, and not where the artifact was resolved.
//
// The assertion is returned once. The same one again, in whatever response, is refused with an error that matches
// ErrReplayed, as Store.ReplayStore describes. The store is given ctx.
func (sp *Provider) ParseXMLArtifactResponse(ctx context.Context, soapResponseXML []byte, possibleRequestIDs []string, artifactRequestID string) (*VerifiedAssertion, error) {
	return sp.parseXMLArtifactResponse(ctx, soapResponseXML, possibleRequestIDs, artifactRequestID)
}

func (sp *Provider) parseXMLArtifactResponse(ctx context.Context, soapResponseXML []byte, possibleRequestIDs []string, artifactRequestID string) (*VerifiedAssertion, error) {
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

	return sp.parseArtifactResponse(ctx, artifactResponseEl, possibleRequestIDs, artifactRequestID, now)
}

func (sp *Provider) parseArtifactResponse(ctx context.Context, artifactResponseEl *etree.Element, possibleRequestIDs []string, artifactRequestID string, now time.Time) (*VerifiedAssertion, error) {
	retErr := &InvalidResponseError{
		Now:      now,
		Response: samlcore.ElementToString(artifactResponseEl),
	}

	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrServerError, err)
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
		var artifactResponse saml.ArtifactResponse
		if err := samlcore.UnmarshalElement(artifactResponseEl, &artifactResponse); err != nil {
			retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, err)
			return nil, retErr
		}

		if err := checkAnswerVersion("artifact response", artifactResponse.Version); err != nil {
			retErr.PrivateErr = err
			return nil, retErr
		}

		if artifactResponse.InResponseTo != artifactRequestID {
			retErr.PrivateErr = responseFailure(saml.ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match the artifact request ID (expected %s)", artifactRequestID))
			return nil, retErr
		}

		if err := sp.checkResponseInstant(ctx, "response", artifactResponse.IssueInstant.Time, now); err != nil {
			retErr.PrivateErr = err
			return nil, retErr
		}

		// SAMLProf §5.4.2 requires the Issuer, and that its Format is that of an entity.
		if artifactResponse.Issuer == nil || artifactResponse.Issuer.Value != metadata.EntityID {
			retErr.PrivateErr = responseFailure(saml.ErrIssuerMismatch, fmt.Errorf("artifact response Issuer does not match the IDP metadata (expected %q)", metadata.EntityID))
			return nil, retErr
		}

		if err := checkAnswerIssuerFormat("the artifact response", artifactResponse.Issuer); err != nil {
			retErr.PrivateErr = err
			return nil, retErr
		}

		if artifactResponse.Status.StatusCode.Value != saml.StatusSuccess {
			retErr.PrivateErr = saml.StatusErrorFromStatus(artifactResponse.Status)
			return nil, retErr
		}
	}

	responseEl, err := xmlutil.FindOneChild(artifactResponseEl, "urn:oasis:names:tc:SAML:2.0:protocol", "Response")
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrInvalidResponse, err)
		return nil, retErr
	}

	receivedResponseEl, err := xmlutil.FindOneChild(receivedArtifactResponseEl, "urn:oasis:names:tc:SAML:2.0:protocol", "Response")
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrInvalidResponse, err)
		return nil, retErr
	}

	// SAMLCore §3.2.2: the Destination of the Response is where the user agent was sent to deliver it, with the
	// artifact in its place, and not the endpoint that the artifact was resolved at.
	assertion, err := sp.parseResponse(ctx, responseEl, receivedResponseEl, possibleRequestIDs, now, signatureRequirement, sp.Config.GetAcsURL(ctx))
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
// currentURL is where the response was received, such as the URL of the request. Its path and query, at the scheme and
// host of AcsURL, are what the Destination of the response is compared with, and so is AcsURL. Its own scheme and host
// are not used, as a client may choose those of a request.
//
// The assertion is returned once. The same one again, in whatever response, is refused with an error that matches
// ErrReplayed, as Store.ReplayStore describes. The store is given ctx.
func (sp *Provider) ParseXMLResponse(ctx context.Context, decodedResponseXML []byte, possibleRequestIDs []string, currentURL url.URL) (*VerifiedAssertion, error) {
	return sp.parseXMLResponse(ctx, decodedResponseXML, samlcore.DetachedSignature{}, possibleRequestIDs, currentURL)
}

// parseXMLResponse is ParseXMLResponse for a response that detached is the signature of, if it is present.
func (sp *Provider) parseXMLResponse(ctx context.Context, decodedResponseXML []byte, detached samlcore.DetachedSignature, possibleRequestIDs []string, currentURL url.URL) (*VerifiedAssertion, error) {
	now := sp.now(ctx)

	var err error

	retErr := &InvalidResponseError{
		Now:      now,
		Response: string(decodedResponseXML),
	}

	// ensure that the response XML is well-formed before we parse it.
	if err := xmlrv.Validate(decodedResponseXML); err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, fmt.Errorf("invalid xml: %w", err))
		return nil, retErr
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(decodedResponseXML); err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, err)
		return nil, retErr
	}

	if doc.Root() == nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, errors.New("invalid xml: no root"))
		return nil, retErr
	}

	requirement := signatureRequired

	if detached.Present() {
		if sp, err = sp.withCurrentIDPMetadata(ctx); err != nil {
			retErr.PrivateErr = responseFailure(saml.ErrServerError, err)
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

const (
	signatureRequired signatureRequirement = iota
	signatureNotRequired

	// signatureOfBinding is that the signature of the binding has verified, and covers the whole Response as one of its
	// own does.
	signatureOfBinding
)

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
func (sp *Provider) parseResponse(ctx context.Context, responseEl, receivedEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement, currentURL url.URL) (*VerifiedAssertion, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, responseFailure(saml.ErrServerError, err)
	}

	metadata := sp.metadata

	// destinationRequired is whether the signature of the Response is what authenticates it, and not that of an
	// ArtifactResponse.
	destinationRequired := signatureRequirement == signatureOfBinding

	// signed is whether the Response has a signature of its own, whether or not one of an ArtifactResponse covers it too.
	signed := signatureRequirement == signatureOfBinding

	if signatureRequirement == signatureOfBinding {
		signatureRequirement = signatureNotRequired
	}

	// SAMLCore §3.2.2 has a signature that is present be verified, also where that of an ArtifactResponse covers the
	// Response, and nothing in a Response whose signature is invalid be relied on. So it is refused here, before any
	// of it is used. Without a signature its assertions must be signed, or be covered by that of the ArtifactResponse.
	switch verifiedEl, err := sp.verifySignature(ctx, receivedEl); err {
	case nil:
		signed = true

		if signatureRequirement == signatureRequired {
			responseEl = verifiedEl
			signatureRequirement = signatureNotRequired
			destinationRequired = true
		}
	case errSignatureElementNotPresent:
	default:
		return nil, err
	}

	encryptedAssertionEls, err := xmlutil.FindChildren(responseEl, "urn:oasis:names:tc:SAML:2.0:assertion", "EncryptedAssertion")
	if err != nil {
		return nil, responseFailure(saml.ErrMalformedRequest, err)
	}

	var response saml.Response

	// validate request attributes.
	{
		if err := samlcore.UnmarshalElement(responseEl, &response); err != nil {
			return nil, responseFailure(saml.ErrMalformedRequest, fmt.Errorf("cannot unmarshal response: %w", err))
		}

		if err := checkAnswerVersion("response", response.Version); err != nil {
			return nil, err
		}

		// If the response is *not* signed, the Destination may be omitted.
		if destinationRequired || response.Destination != "" {
			// SAMLBind §3.4.5.2, §3.5.5.2: the Destination is the location at which the response was received. That may have
			// another query than AcsURL, or the same one in another order. AcsURL itself is accepted too, for a request that
			// has another path or query than the identity provider was given, such as behind a proxy.
			receivedURL, acsURL := sp.receivedURL(ctx, currentURL), samlcore.UrlString(sp.Config.GetAcsURL(ctx))
			if response.Destination != receivedURL && response.Destination != acsURL {
				return nil, responseFailure(saml.ErrDestinationMismatch, fmt.Errorf("`Destination` does not match requested URL or AcsURL (destination %q, requested %q, acs %q)", samlcore.UntrustedValue(response.Destination), receivedURL, acsURL))
			}
		}

		if err := sp.validateRequestID(ctx, response, possibleRequestIDs); err != nil {
			return nil, err
		}

		if err := sp.checkResponseInstant(ctx, "response", response.IssueInstant.Time, now); err != nil {
			return nil, err
		}

		// SAMLProf §4.1.4.2, errata E17: only a Response that isn't signed and has no encrypted assertion may omit it.
		if response.Issuer == nil && (signed || len(encryptedAssertionEls) > 0) && !sp.Config.GetAllowMissingResponseIssuer(ctx) {
			return nil, responseFailure(saml.ErrIssuerMismatch, errors.New("the response has no Issuer, which it must if it is signed or an assertion in it is encrypted"))
		}

		if response.Issuer != nil && response.Issuer.Value != metadata.EntityID {
			return nil, responseFailure(saml.ErrIssuerMismatch, fmt.Errorf("response Issuer does not match the IDP metadata (expected %q)", metadata.EntityID))
		}

		if err := checkAnswerIssuerFormat("the response", response.Issuer); err != nil {
			return nil, err
		}

		if response.Status.StatusCode.Value != saml.StatusSuccess {
			return nil, saml.StatusErrorFromStatus(response.Status)
		}
	}

	assertionEls, receivedAssertionEls, err := receivedChildren(responseEl, receivedEl, xmlutil.SAMLAssertionNamespace, "Assertion")
	if err != nil {
		return nil, responseFailure(saml.ErrMalformedRequest, err)
	}

	// Nothing has authenticated a Response whose assertions still need a signature: neither a signature of its own
	// nor one of an ArtifactResponse around it. Each of its assertions would be decrypted, which is an RSA
	// decryption, and have its signature verified, all for a message that anyone can send. A Response carries one
	// assertion in practice, and only the first that is valid is returned, so one with more is refused before any
	// of them is looked at. SAMLProf §4.1.4.2 allows more, but other implementations refuse them unsigned too, and
	// an assertion beside the one that is signed is a way to wrap a signature.
	if signatureRequirement == signatureRequired {
		if n := len(encryptedAssertionEls) + len(assertionEls); n > 1 {
			return nil, responseFailure(saml.ErrInvalidResponse, fmt.Errorf("an unsigned Response must contain exactly one Assertion or EncryptedAssertion, not %d", n))
		}
	}

	// The signature of the Response, or of the ArtifactResponse that holds it, has now verified if no signature
	// is required of the assertions, and responseEl is then the content that it covers. Only then does a signature
	// cover the EncryptedAssertions in it, as that of an assertion is inside the ciphertext.
	covered := signatureRequirement == signatureNotRequired

	var (
		errs       []error
		assertions []*saml.Assertion
	)

	for _, encryptedAssertionEl := range encryptedAssertionEls {
		assertion, err := sp.parseEncryptedAssertion(ctx, encryptedAssertionEl, possibleRequestIDs, now, signatureRequirement, covered)
		if err == nil {
			err = sp.validateLoginAssertion(ctx, assertion, response, possibleRequestIDs, now)
		}

		if err != nil {
			errs = append(errs, err)
			continue
		}

		assertions = append(assertions, assertion)
	}

	for i, assertionEl := range assertionEls {
		assertion, err := sp.parseAssertion(ctx, assertionEl, receivedAssertionEls[i], possibleRequestIDs, now, signatureRequirement)
		if err == nil {
			err = sp.validateLoginAssertion(ctx, assertion, response, possibleRequestIDs, now)
		}

		if err != nil {
			errs = append(errs, err)
			continue
		}

		assertions = append(assertions, assertion)
	}

	if len(assertions) == 0 {
		if len(errs) > 0 {
			return nil, errs[0]
		}

		return nil, responseFailure(saml.ErrInvalidResponse, errors.New("expected at least one valid Assertion, none found"))
	}

	// if we have at least one assertion, return the first one. It is almost universally true that valid responses
	// contain only one assertion. This is less that fully correct, but we didn't realize that there could be more
	// than one assertion at the time of establishing the public interface of ParseXMLResponse(), so for compatibility
	// we return the first one.
	assertion := assertions[0]

	// Every one that is valid is used, not only the one that is returned, as an assertion with a signature of its own
	// could otherwise be presented again in another Response (SAMLProf §4.1.4.5). The Response is refused if any of
	// them was used before, and then uses up none of the others.
	if err := sp.checkReplay(ctx, assertions...); err != nil {
		return nil, replayFailure(err)
	}

	return &VerifiedAssertion{assertion: assertion, inResponseTo: response.InResponseTo}, nil
}

// receivedURL returns the URL that a response was received at: the path and the query of currentURL, at the scheme and
// host of AcsURL. Those of a request are what the client says they are: a request line with an absolute URL (RFC 9112
// §3.2.2) sets both, with which a response for another service provider would match its Destination.
func (sp *Provider) receivedURL(ctx context.Context, currentURL url.URL) string {
	received := sp.Config.GetAcsURL(ctx)
	received.Path, received.RawPath = currentURL.Path, currentURL.RawPath
	received.RawQuery, received.ForceQuery = currentURL.RawQuery, currentURL.ForceQuery

	return samlcore.UrlString(received)
}

func (sp *Provider) validateRequestID(ctx context.Context, response saml.Response, possibleRequestIDs []string) error {
	if sp.Config.GetValidateRequestID(ctx) != nil {
		return responseFailure(saml.ErrInResponseToMismatch, sp.Config.GetValidateRequestID(ctx)(response, possibleRequestIDs))
	}

	unsolicited := response.InResponseTo == "" && sp.Config.GetAllowIDPInitiated(ctx)
	if !unsolicited && !answersRequest(response.InResponseTo, possibleRequestIDs) {
		return responseFailure(saml.ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match any of the possible request IDs (expected %v)", possibleRequestIDs))
	}

	return nil
}

// answersRequest returns whether inResponseTo is the ID of one of the requests. An empty one is not, also if an empty ID
// is among possibleRequestIDs, as a message without an InResponseTo answers no request.
func answersRequest(inResponseTo string, possibleRequestIDs []string) bool {
	return inResponseTo != "" && slices.Contains(possibleRequestIDs, inResponseTo)
}

// validateLoginAssertion checks what is required of an assertion of response that logs a user in, and not of one that
// answers a query.
func (sp *Provider) validateLoginAssertion(ctx context.Context, assertion *saml.Assertion, response saml.Response, possibleRequestIDs []string, now time.Time) error {
	if err := sp.validateSameRequest(ctx, assertion, response, possibleRequestIDs, now); err != nil {
		return err
	}

	return sp.validateAuthentication(ctx, assertion, now)
}

// validateSameRequest checks that the assertion answers the request that response does, or that neither answers one. Both
// have the ID of the original AuthnRequest, or none if the response is unsolicited (SAMLProf §4.1.4.3 and §4.1.5), so
// the assertion must be confirmed by a bearer confirmation that is valid and has the InResponseTo of the response. With
// a ValidateRequestID the application decides what the response may answer, which then says nothing of the assertion.
func (sp *Provider) validateSameRequest(ctx context.Context, assertion *saml.Assertion, response saml.Response, possibleRequestIDs []string, now time.Time) error {
	if sp.Config.GetValidateRequestID(ctx) != nil {
		return nil
	}

	if slices.ContainsFunc(assertion.Subject.SubjectConfirmations, func(confirmation saml.SubjectConfirmation) bool {
		data := confirmation.SubjectConfirmationData

		return confirmation.Method == samlcore.BearerSubjectConfirmationMethod && data != nil && data.InResponseTo == response.InResponseTo &&
			sp.validateBearerSubjectConfirmation(ctx, confirmation, possibleRequestIDs, now) == nil
	}) {
		return nil
	}

	return responseFailure(saml.ErrInResponseToMismatch, errors.New("the assertion does not answer the request that the response answers"))
}

// parseEncryptedAssertion decrypts and parses the assertion of encryptedAssertionEl. With covered a signature that
// verified covers encryptedAssertionEl: that of the Response it is in, or of the ArtifactResponse that holds the
// Response. Otherwise only a block cipher in GCM mode is decrypted, as the signature of the assertion is inside the
// ciphertext and can only be verified once it is decrypted.
func (sp *Provider) parseEncryptedAssertion(ctx context.Context, encryptedAssertionEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement, covered bool) (*saml.Assertion, error) {
	assertionEl, err := sp.decryptAssertion(ctx, encryptedAssertionEl, covered)
	if err != nil {
		return nil, err
	}

	return sp.parseAssertion(ctx, assertionEl, assertionEl, possibleRequestIDs, now, signatureRequirement)
}

// decryptAssertion returns the Assertion that encryptedAssertionEl holds, with covered as parseEncryptedAssertion
// describes it.
func (sp *Provider) decryptAssertion(ctx context.Context, encryptedAssertionEl *etree.Element, covered bool) (*etree.Element, error) {
	decrypter, err := sp.elementDecrypter(ctx, covered)
	if err != nil {
		return nil, responseFailure(saml.ErrServerError, err)
	}

	// An EncryptedAssertion holds an Assertion (SAMLCore §2.3.4). Another element is refused as decryptElement
	// describes, which for CBC is with the error of a ciphertext whose padding is not valid.
	assertionEl, err := decrypter.DecryptElement(encryptedAssertionEl, "Assertion")
	if err != nil {
		return nil, responseFailure(saml.ErrDecryptionFailed, fmt.Errorf("failed to decrypt EncryptedAssertion: %w", err))
	}

	return assertionEl, nil
}

// encryptionPolicy returns the algorithms the service provider decrypts with, or an error if it is configured with
// an algorithm that is not supported. No key wrap is allowed, as the service provider decrypts with an RSA key and
// doesn't agree keys with ECDH-ES.
func (sp *Provider) encryptionPolicy(ctx context.Context) (*samlcore.EncryptionPolicy, error) {
	policy, err := samlcore.NewEncryptionPolicy("samlsp.Config", true, sp.Config.GetContentEncryptionMethods(ctx), sp.Config.GetKeyTransportMethods(ctx), sp.Config.GetKeyTransportDigestMethods(ctx), nil)
	if err != nil {
		return nil, err
	}

	policy.KeyWraps = nil

	return policy, nil
}

// CheckSigningKey returns an error unless the service provider can sign with Key and Certificate: both are set, the key
// is that of the certificate, it is an RSA or ECDSA key, or any key that SignatureMethod is for, an RSA key is no
// longer than MaximumRSAKeySize, and none of Intermediates is nil. None of AdditionalSigningCertificates may be nil
// either. The validity period of the certificate is not checked. A service provider may have none of Key, Certificate
// and SignatureMethod, and then signs nothing.
//
// A service provider with a key that is not valid can't start a login, unless SendUnsignedAuthnRequests is set, or a
// logout, and serves no signed metadata. With the key of another certificate it can, but the identity provider refuses what
// it signs. An application should call this when it is configured.
func (sp *Provider) CheckSigningKey(ctx context.Context) error {
	if slices.Contains(sp.Config.GetAdditionalSigningCertificates(ctx), nil) {
		return errors.New("one of samlsp.Config.AdditionalSigningCertificates is nil")
	}

	if samlcore.IsNilPrivateKey(sp.Config.GetKey(ctx)) && sp.Config.GetCertificate(ctx) == nil && sp.Config.GetSignatureMethod(ctx) == "" {
		return nil
	}

	if _, err := sp.defaultSigningContext(ctx); err != nil {
		return err
	}

	if err := rsakey.Check(sp.Config.GetKey(ctx).Public()); err != nil {
		return fmt.Errorf("samlsp.Config.Key cannot sign: %w", err)
	}

	certified, ok := sp.Config.GetCertificate(ctx).PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !certified.Equal(sp.Config.GetKey(ctx).Public()) {
		return errors.New("samlsp.Config.Key is not the private key of samlsp.Config.Certificate")
	}

	return nil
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
func (sp *Provider) CheckEncryptionKeys(ctx context.Context) error {
	_, _, err := sp.encryptionKeys(ctx)

	return err
}

// encryptionKeys returns the key that the identity provider is to encrypt to, which is nil if there is none, and every
// key that the service provider decrypts with, that one first.
func (sp *Provider) encryptionKeys(ctx context.Context) (published *samlcore.DecryptionKey, keys []samlcore.DecryptionKey, err error) {
	return samlcore.EncryptionKeyConfig{
		Owner:          "samlsp.Config",
		Certificate:    sp.Config.GetEncryptionCertificate(ctx),
		Key:            sp.Config.GetEncryptionKey(ctx),
		DecryptionKeys: sp.Config.GetDecryptionKeys(ctx),
		Fallback:       func() (samlcore.DecryptionKey, bool) { return sp.signingKeyForDecryption(ctx) },
		RsaOnly:        true,
	}.Keys()
}

// signingKeyForDecryption returns Certificate, which may be nil, and Key as a key to decrypt with, if Key can decrypt.
// xmlenc refuses one that is not an RSA key.
func (sp *Provider) signingKeyForDecryption(ctx context.Context) (samlcore.DecryptionKey, bool) {
	key, ok := sp.Config.GetKey(ctx).(crypto.Decrypter)
	if !ok || samlcore.IsNilPrivateKey(sp.Config.GetKey(ctx)) {
		return samlcore.DecryptionKey{}, false
	}

	return samlcore.DecryptionKey{Certificate: sp.Config.GetCertificate(ctx), Key: key}, true
}

// encryptionKeyDescriptor returns the KeyDescriptor which publishes the key that the identity provider is to encrypt
// to, with exactly the algorithms that are decrypted, if there is one. One that nothing can be decrypted with must not
// be published: decryption requires an RSA key, and valid keys and algorithms. Only the one key is published, and
// never one of DecryptionKeys, as a peer may encrypt to any that it finds (Metadata Interoperability Profile §2.6.1).
func (sp *Provider) encryptionKeyDescriptor(ctx context.Context) (saml.KeyDescriptor, bool) {
	published, _, err := sp.encryptionKeys(ctx)
	if err != nil || published == nil || published.Certificate == nil {
		return saml.KeyDescriptor{}, false
	}

	if _, ok := published.Certificate.PublicKey.(*rsa.PublicKey); !ok {
		return saml.KeyDescriptor{}, false
	}

	policy, err := sp.encryptionPolicy(ctx)
	if err != nil {
		return saml.KeyDescriptor{}, false
	}

	return saml.KeyDescriptor{
		Use: "encryption",
		KeyInfo: saml.KeyInfo{
			X509Data: saml.X509Data{
				X509Certificates: []saml.X509Certificate{
					{Data: base64.StdEncoding.EncodeToString(published.Certificate.Raw)},
				},
			},
		},
		EncryptionMethods: policy.EncryptionMethods(published.AgreesKeys()),
	}, true
}

// elementDecrypter returns the decrypter of the elements which are encrypted to the service provider, with the key
// that its metadata publishes and then its DecryptionKeys. If the keys are not valid it decrypts with none of them. It
// only accepts the algorithms of its encryptionPolicy. With covered a signature that verified covers what is decrypted,
// or the caller has authenticated it otherwise; without it only a block cipher in GCM mode is decrypted (errata
// E93). The policy must be valid.
func (sp *Provider) elementDecrypter(ctx context.Context, covered bool) (samlcore.ElementDecrypter, error) {
	policy, err := sp.encryptionPolicy(ctx)
	if err != nil {
		return samlcore.ElementDecrypter{}, err
	}

	_, keys, err := sp.encryptionKeys(ctx)
	if err != nil {
		return samlcore.ElementDecrypter{}, err
	}

	return samlcore.ElementDecrypter{Keys: keys, Recipient: samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))), Policy: policy, Uncovered: !covered}, nil
}

// parseAssertion verifies the signature of an assertion, if it has one, and then parses and validates the assertion.
// SAMLCore §2.3.3 has a signature that is present be verified, and the contents of an assertion whose signature is
// invalid not be relied on, and §5.3 has only an assertion without a signature inherit that of the message around it.
// So with signatureNotRequired, when the signature of the Response or ArtifactResponse covers assertionEl, a signature
// of its own may be absent but not invalid.
//
// receivedEl is the same assertion as it was received, which its signature is verified on (see receivedChildren).
func (sp *Provider) parseAssertion(ctx context.Context, assertionEl, receivedEl *etree.Element, possibleRequestIDs []string, now time.Time, signatureRequirement signatureRequirement) (*saml.Assertion, error) {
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
	subjectEl, err := samlcore.FindChild(assertionEl, xmlutil.SAMLAssertionNamespace, "Subject")
	if err != nil || subjectEl == nil {
		return false
	}

	encryptedEl, err := samlcore.FindChild(subjectEl, xmlutil.SAMLAssertionNamespace, "EncryptedID")

	return err == nil && encryptedEl != nil
}

// validateNameIDPolicy checks that the identifier of an assertion which answers a request is as the NameIDPolicy of the
// request has it (SAMLCore §3.4.1.1, errata E15). encrypted is whether the assertion had it as an EncryptedID. It
// answers a request if a bearer confirmation that is valid, which is the only kind that the assertion is accepted for,
// is in response to one of possibleRequestIDs. The encrypted format asks for an EncryptedID as EncryptNameID does, and
// says nothing of the format of the identifier that is encrypted.
func (sp *Provider) validateNameIDPolicy(ctx context.Context, assertion *saml.Assertion, possibleRequestIDs []string, now time.Time, encrypted bool) error {
	solicited := slices.ContainsFunc(assertion.Subject.SubjectConfirmations, func(confirmation saml.SubjectConfirmation) bool {
		data := confirmation.SubjectConfirmationData

		return confirmation.Method == samlcore.BearerSubjectConfirmationMethod && data != nil && data.InResponseTo != "" &&
			sp.validateBearerSubjectConfirmation(ctx, confirmation, possibleRequestIDs, now) == nil
	})
	if !solicited {
		return nil
	}

	if sp.Config.GetEncryptNameID(ctx) || sp.Config.GetAuthnNameIDFormat(ctx) == saml.EncryptedNameIDFormat {
		if !encrypted && !sp.Config.GetAllowPlaintextNameID(ctx) {
			return responseFailure(saml.ErrNameIDPolicyNotMet, errors.New("the assertion Subject has no EncryptedID, which was requested"))
		}

		return nil
	}

	format := sp.nameIDFormat(ctx)
	if format == "" || sp.Config.GetAllowOtherNameIDFormat(ctx) || assertion.Subject.NameID == nil {
		return nil
	}

	if assertion.Subject.NameID.Format != format {
		return responseFailure(saml.ErrNameIDPolicyNotMet, fmt.Errorf("the Format of the NameID is %q and %q was requested", assertion.Subject.NameID.Format, format))
	}

	return nil
}

// verifyAssertion verifies the signature of an assertion as parseAssertion describes, and returns the assertion as a
// signature covers it. The signature is one of the role whose certificates roleCerts returns, as for
// verifySignatureOfRole.
func (sp *Provider) verifyAssertion(ctx context.Context, assertionEl, receivedEl *etree.Element, signatureRequirement signatureRequirement, roleCerts func() ([]*x509.Certificate, error)) (*etree.Element, error) {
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
func (sp *Provider) openAssertion(ctx context.Context, assertionEl *etree.Element) (*saml.Assertion, error) {
	// SAMLCore §6.2: an encrypted NameID or Attribute was encrypted before the assertion was signed, so it is
	// decrypted after the signature is verified, from the content that the signature covers. A signature that
	// verified now covers the whole of assertionEl: its own, or else that of the Response or ArtifactResponse, which
	// covers it directly or through the ciphertext of the EncryptedAssertion it was decrypted from. So every part is
	// covered, also one in CBC mode.
	if err := sp.decryptAssertionParts(ctx, assertionEl); err != nil {
		return nil, err
	}

	// parse the assertion we just validated.
	var assertion saml.Assertion
	if err := samlcore.UnmarshalElement(assertionEl, &assertion); err != nil {
		return nil, responseFailure(saml.ErrMalformedRequest, err)
	}

	if err := sp.checkConditions(ctx, &assertion, assertionEl); err != nil {
		return nil, err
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
func (sp *Provider) decryptAssertionParts(ctx context.Context, assertionEl *etree.Element) error {
	subjectEls, err := xmlutil.FindChildren(assertionEl, xmlutil.SAMLAssertionNamespace, "Subject")
	if err != nil {
		return responseFailure(saml.ErrMalformedRequest, err)
	}

	// SAMLCore §2.3.3: the schema has no more than one. The identifiers of several would be read as that of the last.
	if len(subjectEls) > 1 {
		return responseFailure(saml.ErrInvalidResponse, errors.New("the Assertion has more than one Subject"))
	}

	for _, subjectEl := range subjectEls {
		confirmationEls, err := xmlutil.FindChildren(subjectEl, xmlutil.SAMLAssertionNamespace, "SubjectConfirmation")
		if err != nil {
			return responseFailure(saml.ErrMalformedRequest, err)
		}

		for _, parentEl := range append([]*etree.Element{subjectEl}, confirmationEls...) {
			if err = checkIdentifier(parentEl); err != nil {
				return responseFailure(saml.ErrInvalidResponse, err)
			}

			if err = sp.decryptChildElements(ctx, parentEl, "EncryptedID", "NameID"); err != nil {
				return err
			}
		}
	}

	statementEls, err := xmlutil.FindChildren(assertionEl, xmlutil.SAMLAssertionNamespace, "AttributeStatement")
	if err != nil {
		return responseFailure(saml.ErrMalformedRequest, err)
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
		els, err := xmlutil.FindChildren(parentEl, xmlutil.SAMLAssertionNamespace, tag)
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
func (sp *Provider) decryptChildElements(ctx context.Context, parentEl *etree.Element, encryptedTag, tag string) error {
	encryptedEls, err := xmlutil.FindChildren(parentEl, xmlutil.SAMLAssertionNamespace, encryptedTag)
	if err != nil || len(encryptedEls) == 0 {
		return responseFailure(saml.ErrMalformedRequest, err)
	}

	decrypter, err := sp.elementDecrypter(ctx, true)
	if err != nil {
		return responseFailure(saml.ErrServerError, err)
	}

	for _, encryptedEl := range encryptedEls {
		plainEl, err := decrypter.DecryptElement(encryptedEl, tag)
		if err != nil {
			return responseFailure(saml.ErrDecryptionFailed, fmt.Errorf("failed to decrypt %s: %w", encryptedTag, err))
		}

		index := encryptedEl.Index()
		parentEl.RemoveChildAt(index)
		parentEl.InsertChildAt(index, plainEl)
	}

	return nil
}

// DecryptNameID returns the NameID that an EncryptedID element holds (SAMLCore §2.2.4), decrypted with EncryptionKey,
// or Key if it is not set, or one of DecryptionKeys. It is for an EncryptedID that ParseResponse doesn't see, such as
// that of a LogoutRequest the identity provider sent (SAMLCore §3.7.1). The caller must first verify the signature of
// the message, and pass the EncryptedID of the content that the signature covers (SAMLCore §6.2, errata E93), as it is
// decrypted as one that is covered, also in CBC mode. Only the algorithms of ContentEncryptionMethods,
// KeyTransportMethods and KeyTransportDigestMethods are decrypted. The error may describe why decryption failed, and
// must not be sent to the peer.
func (sp *Provider) DecryptNameID(ctx context.Context, encryptedID *etree.Element) (*saml.NameID, error) {
	if encryptedID == nil {
		return nil, errors.New("there is no EncryptedID")
	}

	decrypter, err := sp.elementDecrypter(ctx, true)
	if err != nil {
		return nil, err
	}

	return decrypter.DecryptNameID(encryptedID)
}

// idpElementEncrypter returns the encrypter of elements to the identity provider: to the first key in its metadata
// that is for encryption, or else the first that is for any use, which it can encrypt to, with the algorithms
// negotiated from the EncryptionMethods of that key (SAMLProfiles §4.4.5, SAMLMeta §2.4.1.1). The key is an RSA
// key, which the key is transported to with RSA-OAEP, or an elliptic curve key on P-256, P-384 or P-521, with which
// a key is agreed by ECDH-ES.
func (sp *Provider) idpElementEncrypter(ctx context.Context) (*samlcore.ElementEncrypter, error) {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot encrypt to the identity provider without its metadata: %w", err)
	}

	var keyDescriptors []saml.KeyDescriptor
	for _, descriptor := range metadata.IDPSSODescriptors {
		keyDescriptors = append(keyDescriptors, descriptor.KeyDescriptors...)
	}

	return encrypterTo(metadata.EntityID, keyDescriptors)
}

// encrypterTo is idpElementEncrypter for the keyDescriptors of a role of the identity provider with that entity ID.
func encrypterTo(entityID string, keyDescriptors []saml.KeyDescriptor) (*samlcore.ElementEncrypter, error) {
	policy, err := samlcore.NewEncryptionPolicy("samlsp.Config", false, nil, nil, nil, nil)
	if err != nil {
		return nil, err
	}

	for _, use := range []string{"encryption", ""} {
		for _, keyDescriptor := range keyDescriptors {
			if keyDescriptor.Use != use {
				continue
			}

			cert, err := samlcore.ParseCert(samlcore.FirstCertificateData(keyDescriptor))
			if err != nil {
				continue
			}

			if !samlcore.IsEncryptableKey(cert.PublicKey) {
				continue
			}

			encrypter, err := policy.EncrypterFor(keyDescriptor.EncryptionMethods, samlcore.EncryptionChoice{}, cert.PublicKey)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", entityID, err)
			}

			return &samlcore.ElementEncrypter{Certificate: cert, Encrypter: encrypter, Recipient: entityID}, nil
		}
	}

	return nil, fmt.Errorf("the identity provider %q has no encryption key in its metadata that can be encrypted to", entityID)
}

// validateAssertion checks that the conditions specified in assertion match
// the requirements to accept. If validation fails, it returns an error describing
// the failure. (The digital signature on the assertion is not checked -- this
// should be done before calling this function).
func (sp *Provider) validateAssertion(ctx context.Context, assertion *saml.Assertion, possibleRequestIDs []string, now time.Time) error {
	if err := sp.validateAssertionIssue(ctx, assertion, now); err != nil {
		return err
	}

	if err := sp.validateSubjectConfirmations(ctx, assertion, possibleRequestIDs, now); err != nil {
		return err
	}

	return sp.validateConditions(ctx, assertion, now)
}

// validateAuthentication checks that the assertion states that the user authenticated, and did so in the way that
// RequestedAuthnContext asks for, and as recently as MaxAuthnAge or ForceAuthn does. An AuthnRequest need not be signed,
// and an unsolicited response has none, so the identity provider may never have been asked for either. One
// AuthnStatement must meet both, as an old authentication with a strong context and a recent one with a weak context are
// not a recent one with a strong context.
func (sp *Provider) validateAuthentication(ctx context.Context, assertion *saml.Assertion, now time.Time) error {
	// SAMLProf §4.1.4.2: the assertions of a response have at least one AuthnStatement, for the authentication of the
	// user. An assertion without one, as is issued for a query, says nothing of a login, whoever presents it.
	if len(assertion.AuthnStatements) == 0 {
		return responseFailure(saml.ErrInvalidResponse, errors.New("the assertion has no AuthnStatement"))
	}

	if err := sp.validateSessionEnd(ctx, assertion, now); err != nil {
		return err
	}

	maxAge, limited := sp.maxAuthnAge(ctx)
	if !limited && sp.Config.GetRequestedAuthnContext(ctx) == nil {
		return nil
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

// validateSessionEnd checks that the session which the assertion is for is not over at the identity provider, which it is
// at the earliest SessionNotOnOrAfter (SAMLProf §4.1.4.3).
func (sp *Provider) validateSessionEnd(ctx context.Context, assertion *saml.Assertion, now time.Time) error {
	if sp.Config.GetIgnoreSessionNotOnOrAfter(ctx) {
		return nil
	}

	for _, statement := range assertion.AuthnStatements {
		if end := statement.SessionNotOnOrAfter; end != nil && sp.clockSkew(ctx).PastValidity(end.Time, now) {
			return responseFailure(saml.ErrAssertedSessionExpired, fmt.Errorf("the session at the identity provider ended at %s", end.Time))
		}
	}

	return nil
}

// validateAuthnStatement is validateAuthentication for one AuthnStatement, whose age is only checked if limited is set.
func (sp *Provider) validateAuthnStatement(ctx context.Context, statement saml.AuthnStatement, maxAge time.Duration, limited bool, now time.Time) error {
	if limited && sp.clockSkew(ctx).PastValidity(statement.AuthnInstant.Add(maxAge), now) {
		return responseFailure(saml.ErrAuthnTooOld, fmt.Errorf("the user authenticated at %s, which is longer than %s ago", statement.AuthnInstant.Time, maxAge))
	}

	if sp.Config.GetRequestedAuthnContext(ctx) == nil {
		return nil
	}

	session, err := samlcore.AssertedSession(saml.Session{CreateTime: statement.AuthnInstant.Time, Index: statement.SessionIndex}, statement.AuthnContext)
	if err != nil {
		return responseFailure(saml.ErrAuthnContextMismatch, err)
	}

	enforcer := sp.Config.GetAuthnContextEnforcer(ctx)
	if enforcer == nil {
		enforcer = saml.DefaultAuthnContextEnforcer{}
	}

	if err := enforcer.SatisfiesAuthnContext(ctx, sp.Metadata(ctx), sp.Config.GetRequestedAuthnContext(ctx), session); err != nil {
		return responseFailure(saml.ErrAuthnContextMismatch, err)
	}

	return nil
}

// maxAuthnAge returns the longest time since the user authenticated that an assertion is accepted for, and whether
// there is any limit.
func (sp *Provider) maxAuthnAge(ctx context.Context) (maxAge time.Duration, limited bool) {
	switch {
	case sp.Config.GetMaxAuthnAge(ctx) != 0:
		return sp.Config.GetMaxAuthnAge(ctx), true
	case sp.Config.GetForceAuthn(ctx) != nil && *sp.Config.GetForceAuthn(ctx):
		return sp.maxIssueDelay(ctx), true
	default:
		return 0, false
	}
}

// validateAssertionIssue checks the version of the assertion, and that the identity provider issued it, and did so
// recently.
func (sp *Provider) validateAssertionIssue(ctx context.Context, assertion *saml.Assertion, now time.Time) error {
	if err := checkAnswerVersion("assertion", assertion.Version); err != nil {
		return err
	}

	if err := sp.checkResponseInstant(ctx, "assertion", assertion.IssueInstant.Time, now); err != nil {
		return err
	}

	return sp.validateAssertionIssuer(ctx, assertion)
}

// validateAssertionIssuer checks that the identity provider issued the assertion.
func (sp *Provider) validateAssertionIssuer(ctx context.Context, assertion *saml.Assertion) error {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return responseFailure(saml.ErrServerError, err)
	}

	if assertion.Issuer.Value != metadata.EntityID {
		return responseFailure(saml.ErrIssuerMismatch, fmt.Errorf("issuer is not %q", metadata.EntityID))
	}

	return checkAnswerIssuerFormat("the assertion", &assertion.Issuer)
}

// validateConditions checks that the assertion is valid now, and for this service provider.
func (sp *Provider) validateConditions(ctx context.Context, assertion *saml.Assertion, now time.Time) error {
	if assertion.Conditions != nil {
		if sp.clockSkew(ctx).BeforeValidity(assertion.Conditions.NotBefore.Time, now) {
			return responseFailure(saml.ErrResponseNotYetValid, errors.New("assertion Conditions is not yet valid"))
		}

		// SAMLCore §2.5.1.2: without a NotOnOrAfter the Conditions have no expiry.
		if notOnOrAfter := assertion.Conditions.NotOnOrAfter; !notOnOrAfter.IsZero() && sp.clockSkew(ctx).PastValidity(notOnOrAfter.Time, now) {
			return responseFailure(saml.ErrResponseExpired, errors.New("assertion Conditions is expired"))
		}
	}

	return sp.validateAudienceRestriction(ctx, assertion)
}

func (sp *Provider) validateSubjectConfirmations(ctx context.Context, assertion *saml.Assertion, possibleRequestIDs []string, now time.Time) error {
	if assertion.Subject == nil {
		return responseFailure(saml.ErrInvalidResponse, errors.New("assertion Subject does not contain a bearer SubjectConfirmation"))
	}

	var failures confirmationErrors

	for _, subjectConfirmation := range assertion.Subject.SubjectConfirmations {
		if subjectConfirmation.Method != samlcore.BearerSubjectConfirmationMethod {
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
		return responseFailure(saml.ErrInvalidResponse, errors.New("assertion Subject does not contain a bearer SubjectConfirmation"))
	}

	return failures
}

func (sp *Provider) validateBearerSubjectConfirmation(ctx context.Context, subjectConfirmation saml.SubjectConfirmation, possibleRequestIDs []string, now time.Time) error {
	data := subjectConfirmation.SubjectConfirmationData
	if data == nil {
		return responseFailure(saml.ErrInvalidResponse, errors.New("assertion SubjectConfirmation does not contain SubjectConfirmationData"))
	}

	if !sp.Config.GetAllowIDPInitiated(ctx) || data.InResponseTo != "" {
		if !answersRequest(data.InResponseTo, possibleRequestIDs) {
			return responseFailure(saml.ErrInResponseToMismatch, fmt.Errorf("assertion SubjectConfirmation one of the possible request IDs (%v)", possibleRequestIDs))
		}
	}

	if data.Recipient != samlcore.UrlString(sp.Config.GetAcsURL(ctx)) {
		return responseFailure(saml.ErrDestinationMismatch, fmt.Errorf("assertion SubjectConfirmation Recipient is not %s", samlcore.UrlString(sp.Config.GetAcsURL(ctx))))
	}

	// SAMLProf §4.1.4.2: a bearer confirmation must not have a NotBefore, but some identity providers send one. What it
	// means is defined in SAMLCore §2.4.1.2, so it is held to that.
	if sp.clockSkew(ctx).BeforeValidity(data.NotBefore.Time, now) {
		return responseFailure(saml.ErrResponseNotYetValid, errors.New("assertion SubjectConfirmationData is not yet valid"))
	}

	if sp.clockSkew(ctx).PastValidity(data.NotOnOrAfter.Time, now) {
		return responseFailure(saml.ErrResponseExpired, errors.New("assertion SubjectConfirmationData is expired"))
	}

	return nil
}

func (sp *Provider) validateAudienceRestriction(ctx context.Context, assertion *saml.Assertion) error {
	if sp.Config.GetValidateAudienceRestriction(ctx) != nil {
		if err := sp.Config.GetValidateAudienceRestriction(ctx)(assertion); err != nil {
			return responseFailure(saml.ErrAudienceMismatch, fmt.Errorf("audience restriction validation failed: %w", err))
		}

		return nil
	}

	if assertion.Conditions == nil || len(assertion.Conditions.AudienceRestrictions) == 0 {
		return responseFailure(saml.ErrAudienceMismatch, errors.New("assertion Conditions does not contain an AudienceRestriction"))
	}

	audience := samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx)))

	for _, audienceRestriction := range assertion.Conditions.AudienceRestrictions {
		if !slices.ContainsFunc(audienceRestriction.Audiences, func(a saml.Audience) bool { return a.Value == audience }) {
			return responseFailure(saml.ErrAudienceMismatch, fmt.Errorf("assertion Conditions AudienceRestriction does not contain %q", audience))
		}
	}

	return nil
}

// minimumSigningKeySize returns the size in bits of the smallest key of the type that the identity provider may sign with, or 0
// for another type.
func (sp *Provider) minimumSigningKeySize(ctx context.Context, algorithm x509.PublicKeyAlgorithm) int {
	switch algorithm {
	case x509.RSA:
		if minimum := sp.Config.GetMinimumSigningRSAKeySize(ctx); minimum > 0 {
			return minimum
		}

		return saml.DefaultMinimumRSAKeySize
	case x509.ECDSA:
		return saml.DefaultMinimumECKeySize
	default:
		return 0
	}
}

// signaturePolicy returns the algorithms the service provider accepts a signature with, and whether it requires
// exclusive canonicalization, or an error if it is configured with an algorithm it can't verify. A key of the identity
// provider that is smaller than minimumSigningKeySize verifies nothing, wherever it is configured.
func (sp *Provider) signaturePolicy(ctx context.Context) (*sigverify.Policy, error) {
	policy, err := sigverify.NewPolicy("samlsp.Config", sp.Config.GetSignatureMethods(ctx), sp.Config.GetDigestMethods(ctx), sp.Config.GetRequireExclusiveCanonicalization(ctx))
	if err != nil {
		return nil, err
	}

	policy.IgnoreCertificateValidityPeriod = sp.Config.GetIgnoreSigningCertificateValidityPeriod(ctx)
	policy.AcceptDERSignatures = sp.Config.GetAcceptDERSignatures(ctx)
	policy.Clock = sp.Config.GetClock(ctx)
	policy.EnforceKey = func(key sigverify.Key) error {
		return samlcore.CheckVerificationKey(key.PublicKey, sp.minimumSigningKeySize(ctx, x509.RSA), sp.minimumSigningKeySize(ctx, x509.ECDSA))
	}

	return policy, nil
}

// validateSignature returns nil iff the Signature embedded in the element is valid.
func (sp *Provider) validateSignature(ctx context.Context, el *etree.Element) error {
	_, err := sp.verifySignature(ctx, el)
	return err
}

// verifySignature checks the Signature embedded in the element and returns the content to use.
//
// That is what the signature covers rather than el, which can differ. For example, exclusive
// canonicalization omits unused namespace declarations, while encoding/xml matches attributes against
// xmlns:name.
func (sp *Provider) verifySignature(ctx context.Context, el *etree.Element) (*etree.Element, error) {
	return sp.verifySignatureOfRole(ctx, el, func() ([]*x509.Certificate, error) { return sp.getIDPSigningCerts(ctx) })
}

// verifySignatureOfRole is verifySignature for a role of the identity provider whose signing certificates in its
// metadata are what roleCerts returns. They are only used if no certificate or fingerprint is configured.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *Provider) verifySignatureOfRole(ctx context.Context, el *etree.Element, roleCerts func() ([]*x509.Certificate, error)) (*etree.Element, error) {
	sigEl, err := samlcore.FindChild(el, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return nil, responseFailure(saml.ErrInvalidSignature, err)
	}

	if sigEl == nil {
		return nil, errSignatureElementNotPresent
	}

	// This is also for a certificate that is configured, as the entity ID and the endpoints are those of the metadata.
	if _, err = sp.CurrentIDPMetadata(ctx); err != nil {
		return nil, responseFailure(saml.ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	var certs []*x509.Certificate
	if sp.Config.GetIDPCertificateFingerprint(ctx) == nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) == nil && sp.Config.GetIDPCertificate(ctx) == nil {
		certs, err = roleCerts()
		if err != nil {
			return nil, responseFailure(saml.ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}
	}

	if sp.Config.GetIDPCertificateFingerprint(ctx) != nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) != nil && sp.Config.GetIDPCertificate(ctx) == nil {
		certs, err = sp.getCertBasedOnFingerprint(ctx, el)
		if err != nil {
			err = fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err)
			if errors.Is(err, saml.ErrServerError) {
				return nil, err
			}

			return nil, responseFailure(saml.ErrInvalidSignature, err)
		}
	}

	if sp.Config.GetIDPCertificateFingerprint(ctx) == nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) == nil && sp.Config.GetIDPCertificate(ctx) != nil {
		cert, err := samlcore.ParseCert(*sp.Config.GetIDPCertificate(ctx))
		if err != nil {
			return nil, responseFailure(saml.ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}

		certs = append(certs, cert)
	}

	if len(certs) == 0 {
		return nil, responseFailure(saml.ErrServerError, fmt.Errorf("cannot validate signature on %s: saml config not set up properly, specify either idp metadata url, fingerprints or actual certificate", el.Tag))
	}

	policy, err := sp.signaturePolicy(ctx)
	if err != nil {
		return nil, responseFailure(saml.ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	if certs, err = policy.AllowedCertificates(certs); err != nil {
		return nil, responseFailure(saml.ErrInvalidSignature, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	validationContext, detached, err := sigverify.ValidationContext(el, certs, policy)
	if err != nil {
		return nil, responseFailure(saml.ErrInvalidSignature, err)
	}

	if sp.Config.GetSignatureVerifier(ctx) != nil {
		// A SignatureVerifier needn't hold the signature to the SAML profile as Validate does, so it is done here.
		if err := validationContext.CheckSignatureProfile(detached); err != nil {
			return nil, responseFailure(saml.ErrInvalidSignature, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}

		// A SignatureVerifier may not look at the algorithms of the context, so they are held to here.
		if err := policy.AcceptsSignatureAlgorithms(sigEl); err != nil {
			return nil, responseFailure(saml.ErrInvalidSignature, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}

		verified, err := sp.Config.GetSignatureVerifier(ctx).VerifySignature(validationContext, detached)
		if err != nil {
			return nil, responseFailure(saml.ErrInvalidSignature, err)
		}

		if err = checkVerifiedElement(el, verified); err != nil {
			return nil, responseFailure(saml.ErrInvalidSignature, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
		}

		return verified, nil
	}

	verified, err := validationContext.Validate(detached)
	if err != nil {
		return nil, envelopedSignatureFailure(validationContext, detached, certs, fmt.Errorf("cannot validate signature on %s: %w", el.Tag, err))
	}

	return verified, nil
}

// checkVerifiedElement returns an error unless verified, which a SignatureVerifier returned for el, is that element.
func checkVerifiedElement(el, verified *etree.Element) error {
	switch {
	case verified == nil:
		return errors.New("the SignatureVerifier returned no element")
	case verified.Tag != el.Tag || verified.NamespaceURI() != el.NamespaceURI():
		return fmt.Errorf("the SignatureVerifier returned another element: %s", verified.Tag)
	case verified.SelectAttrValue("ID", "") != el.SelectAttrValue("ID", ""):
		return errors.New("the SignatureVerifier returned an element with another ID")
	default:
		return nil
	}
}

// SignLogoutRequest adds the `Signature` element to the `LogoutRequest`. It replaces the one that is there, and signs
// with SignatureMethod, or the default for the type of Key if that is empty.
func (sp *Provider) SignLogoutRequest(ctx context.Context, req *saml.LogoutRequest) error {
	signingContext, err := sp.messageSigningContext(ctx, req.Destination)
	if err != nil {
		return err
	}

	_, err = samlcore.SignMessageEnveloped(signingContext, req)

	return err
}

// MakeLogoutRequest is MakeSessionLogoutRequest for a NameID with the value nameID, the format of AuthnNameIDFormat and
// the entity IDs of both providers as its qualifiers if the format defines them, and for no session index. Such a
// request only ends the session if that is the NameID that the identity provider asserted, and if it doesn't need the
// index, which SAMLProf §4.4.4.1 requires. Use MakeSessionLogoutRequest if the assertion is at hand.
func (sp *Provider) MakeLogoutRequest(ctx context.Context, idpURL, nameID string) (*saml.LogoutRequest, error) {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	identifier := saml.NameID{Format: sp.nameIDFormat(ctx), Value: nameID}
	if samlcore.NameIDFormatDefinesQualifiers(identifier.Format) {
		identifier.NameQualifier = metadata.EntityID
		identifier.SPNameQualifier = samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx)))
	}

	return sp.MakeSessionLogoutRequest(ctx, idpURL, identifier)
}

// MakeSessionLogoutRequest produces a new LogoutRequest object for idpURL, the Location of a SingleLogoutService of the
// identity provider. The nameID must be the one of the assertion that the session was made from, with all of its
// attributes, and sessionIndexes those of its AuthnStatements, of which there must be at least one (SAMLProf §4.4.4.1).
// With EncryptNameID it identifies the principal with an EncryptedID in place of the NameID. It is signed if the
// service provider has a Key, with SignatureMethod or the default for the key. It returns an error that wraps
// ErrInsecureEndpoint if idpURL is not https, unless AllowInsecureIdentityProviderEndpoints is set, and one if the value of
// nameID is empty.
func (sp *Provider) MakeSessionLogoutRequest(ctx context.Context, idpURL string, nameID saml.NameID, sessionIndexes ...string) (*saml.LogoutRequest, error) {
	// SAMLCore §3.7.1 requires an identifier, and §1.3.1 that it isn't only white space.
	if strings.TrimSpace(nameID.Value) == "" {
		return nil, errors.New("cannot make a LogoutRequest: the NameID is empty")
	}

	if err := sp.checkIDPEndpoint(ctx, idpURL); err != nil {
		return nil, err
	}

	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	req := saml.LogoutRequest{
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		IssueInstant: saml.RelaxedTime{Time: sp.now(ctx)},
		Version:      "2.0",
		Destination:  idpURL,
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx))),
		},
		NameID: &nameID,
	}

	for _, index := range sessionIndexes {
		req.SessionIndexes = append(req.SessionIndexes, saml.SessionIndex{Value: index})
	}

	// SAMLCore §6.2: the NameID is encrypted first, and the signature is then calculated over the message
	// which contains the EncryptedID.
	if sp.Config.GetEncryptNameID(ctx) {
		encrypter, err := sp.idpElementEncrypter(ctx)
		if err != nil {
			return nil, err
		}

		if req.EncryptedID, err = encrypter.EncryptNameID(req.NameID); err != nil {
			return nil, fmt.Errorf("cannot encrypt the NameID: %w", err)
		}

		req.NameID = nil
	}

	if sp.signsLogoutMessages(ctx) {
		if err := sp.SignLogoutRequest(ctx, &req); err != nil {
			return nil, err
		}
	} else if err := samlcore.CheckXMLCharacters(req.Element()); err != nil {
		return nil, err
	}

	return &req, nil
}

// MakeLogoutResponse produces a new LogoutResponse object for idpURL and logoutRequestID. It returns an error that
// wraps ErrInsecureEndpoint if idpURL is not https, unless AllowInsecureIdentityProviderEndpoints is set.
func (sp *Provider) MakeLogoutResponse(ctx context.Context, idpURL, logoutRequestID string) (*saml.LogoutResponse, error) {
	if err := sp.checkIDPEndpoint(ctx, idpURL); err != nil {
		return nil, err
	}

	response := sp.newLogoutResponse(ctx, idpURL, logoutRequestID, saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}})

	if sp.signsLogoutMessages(ctx) {
		if err := sp.SignLogoutResponse(ctx, response); err != nil {
			return nil, err
		}
	} else if err := samlcore.CheckXMLCharacters(response.Element()); err != nil {
		return nil, err
	}

	return response, nil
}

// SignLogoutResponse adds the `Signature` element to the `LogoutResponse`. It replaces the one that is there, and signs
// with SignatureMethod, or the default for the type of Key if that is empty.
func (sp *Provider) SignLogoutResponse(ctx context.Context, resp *saml.LogoutResponse) error {
	signingContext, err := sp.messageSigningContext(ctx, resp.Destination)
	if err != nil {
		return err
	}

	_, err = samlcore.SignMessageEnveloped(signingContext, resp)

	return err
}

// nameIDPolicy returns the NameIDPolicy of an authentication request. AllowCreate SHOULD be true unless it means
// something to the service provider, and MUST NOT be used with the transient format (SAMLCore §3.4.1.1, errata E14).
func (sp *Provider) nameIDPolicy(ctx context.Context) *saml.NameIDPolicy {
	format := sp.nameIDFormat(ctx)
	if sp.Config.GetEncryptNameID(ctx) {
		format = string(saml.EncryptedNameIDFormat)
	}

	policy := &saml.NameIDPolicy{}
	if format != "" {
		policy.Format = &format
	}

	if format != string(saml.TransientNameIDFormat) {
		allowCreate := true
		policy.AllowCreate = &allowCreate
	}

	return policy
}

// nameIDFormat returns AuthnNameIDFormat, or "" for the unspecified format, which is what leaving out the Format means.
func (sp *Provider) nameIDFormat(ctx context.Context) string {
	if sp.Config.GetAuthnNameIDFormat(ctx) == saml.UnspecifiedNameIDFormat {
		return ""
	}

	return string(sp.Config.GetAuthnNameIDFormat(ctx))
}

// ValidateLogoutResponseRequest validates the LogoutResponse content from the request. See
// ValidateLogoutResponseForm for possibleRequestIDs, and for ErrPartialLogout, which a valid response may return.
func (sp *Provider) ValidateLogoutResponseRequest(req *http.Request, possibleRequestIDs []string) error {
	ctx := req.Context()

	parameters, err := sigverify.RedirectParameters(req.URL.RawQuery)
	if err != nil {
		return &InvalidResponseError{Now: sp.now(ctx), PrivateErr: responseFailure(saml.ErrMalformedRequest, err)}
	}

	if parameters["SAMLResponse"] != "" {
		return sp.ValidateLogoutResponseRedirect(ctx, req.URL, possibleRequestIDs)
	}

	if err = req.ParseForm(); err != nil {
		return &InvalidResponseError{Now: sp.now(ctx), PrivateErr: responseFailure(saml.ErrMalformedRequest, fmt.Errorf("unable to parse form: %w", err))}
	}

	return sp.validateLogoutResponseForm(ctx, req.PostForm, possibleRequestIDs)
}

// ValidateLogoutResponseForm returns a nil error if the logout response is valid and everything was logged out. It
// returns ErrPartialLogout, which is not an InvalidResponseError, if the response is valid but the identity provider
// could not log the user out of every other service provider (SAMLCore §3.7.3.2). The request has then been answered,
// so stop accepting its ID, and tell the user that they may still be logged in elsewhere. It is for the HTTP-POST
// binding. Use ValidateLogoutResponseRequest for one that may be on the HTTP-POST-SimpleSign binding, whose signature
// is in other fields of the form.
//
// The response must be in response to one of possibleRequestIDs, which are the IDs of the requests the
// caller has sent and not yet received a response to. Use MakeLogoutRequest to obtain the ID of a
// request, then send it with its Redirect or Post method. A caller should stop accepting an ID once it
// has been used.
//
// A signed response is accepted once. The same one again is refused with an error that matches ErrReplayed, as
// Store.ReplayStore describes, so each must only be validated once. One without a signature, which
// AllowUnsignedLogoutResponse accepts, isn't recorded, as anyone can make another.
func (sp *Provider) ValidateLogoutResponseForm(ctx context.Context, postFormData string, possibleRequestIDs []string) error {
	return sp.validateLogoutResponseForm(ctx, url.Values{"SAMLResponse": {postFormData}}, possibleRequestIDs)
}

// validateLogoutResponseForm validates the logout response in the form, which is on the HTTP-POST-SimpleSign binding if
// it has a signature there, and otherwise on the HTTP-POST binding.
func (sp *Provider) validateLogoutResponseForm(ctx context.Context, form url.Values, possibleRequestIDs []string) error {
	retErr := &InvalidResponseError{
		Now: sp.now(ctx),
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, fmt.Errorf("unable to parse base64: %w", err))
		return retErr
	}

	retErr.Response = string(rawResponseBuf)

	// TODO(ross): add test case for this (SLO does not have tests right now).
	if err := xmlrv.Validate(rawResponseBuf); err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, fmt.Errorf("response contains invalid XML: %w", err))
		return retErr
	}

	responseEl, err := samlcore.RootElement(rawResponseBuf)
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, err)
		return retErr
	}

	sp, err = sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrServerError, fmt.Errorf("cannot validate signature on %s: %w", responseEl.Tag, err))
		return retErr
	}

	detached := samlcore.DetachedSignature{Simple: samlcore.ReadSimpleSignature(form), Message: rawResponseBuf, RelayState: form.Get("RelayState")}
	if detached.Present() {
		if err = sp.verifyDetachedSignature(ctx, detached, "SAMLResponse"); err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	verifiedEl, signed, err := sp.verifyLogoutResponseSignature(ctx, responseEl, detached.Present())
	if err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	var resp saml.LogoutResponse
	if err := samlcore.UnmarshalElement(verifiedEl, &resp); err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, err)
		return retErr
	}

	if err = sp.validateLogoutResponse(ctx, &resp, signed, possibleRequestIDs); err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	return samlcore.PartialLogout(&resp)
}

// ValidateLogoutResponseRedirect returns a nil error if the logout response in the query of the URL
// is valid. The URL must be as it was received, because the signature covers the query as it was sent.
// See ValidateLogoutResponseForm for possibleRequestIDs, and for ErrPartialLogout, which a valid response may return.
//
// The signature must be in the SigAlg and Signature parameters as SAMLBind §3.4.4.1 requires, or else
// embedded in the message, which that section does not allow but some identity providers send. A message
// that inflates to more than 64 KiB is refused.
//
// URL Binding appears to be gzip / flate encoded
// See https://www.oasis-open.org/committees/download.php/20645/sstc-saml-tech-overview-2%200-draft-10.pdf  6.6.
func (sp *Provider) ValidateLogoutResponseRedirect(ctx context.Context, u *url.URL, possibleRequestIDs []string) error {
	retErr := &InvalidResponseError{
		Now: sp.now(ctx),
	}

	parameters, err := sigverify.RedirectParameters(u.RawQuery)
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, err)
		return retErr
	}

	sp, err = sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrServerError, fmt.Errorf("cannot validate signature: %w", err))
		return retErr
	}

	_, hasSignature := parameters["Signature"]
	_, hasAlgorithm := parameters["SigAlg"]

	signedInQuery := hasSignature || hasAlgorithm
	if signedInQuery {
		if err = sp.verifyDetachedSignature(ctx, samlcore.DetachedSignature{RedirectQuery: u.RawQuery}, "SAMLResponse"); err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	queryParameterData, err := url.QueryUnescape(parameters["SAMLResponse"])
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, fmt.Errorf("unable to parse SAMLResponse: %w", err))
		return retErr
	}

	rawResponseBuf, err := base64.StdEncoding.DecodeString(queryParameterData)
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, fmt.Errorf("unable to parse base64: %w", err))
		return retErr
	}

	retErr.Response = string(rawResponseBuf)

	gr, err := io.ReadAll(samlcore.NewSaferFlateReader(bytes.NewBuffer(rawResponseBuf)))
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, err)
		return retErr
	}

	if err := xmlrv.Validate(gr); err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, err)
		return retErr
	}

	verifiedEl, err := samlcore.RootElement(gr)
	if err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, err)
		return retErr
	}

	signed := signedInQuery

	// A signature in the query covers the whole message, so all of it is verified content.
	if !signedInQuery {
		if verifiedEl, signed, err = sp.verifyLogoutResponseSignature(ctx, verifiedEl, false); err != nil {
			retErr.PrivateErr = err
			return retErr
		}
	}

	var resp saml.LogoutResponse
	if err := samlcore.UnmarshalElement(verifiedEl, &resp); err != nil {
		retErr.PrivateErr = responseFailure(saml.ErrMalformedRequest, err)
		return retErr
	}

	if err = sp.validateLogoutResponse(ctx, &resp, signed, possibleRequestIDs); err != nil {
		retErr.PrivateErr = err
		return retErr
	}

	return samlcore.PartialLogout(&resp)
}

// verifyLogoutResponseSignature returns the content that the signature embedded in a LogoutResponse covers, or all of
// el if it has none and a detached signature, which has verified, covers it or AllowUnsignedLogoutResponse is set. It also
// returns whether there is a signature of either kind.
func (sp *Provider) verifyLogoutResponseSignature(ctx context.Context, el *etree.Element, detached bool) (verified *etree.Element, signed bool, err error) {
	verified, err = sp.verifySignature(ctx, el)
	if err == errSignatureElementNotPresent && (detached || sp.Config.GetAllowUnsignedLogoutResponse(ctx)) {
		return el, detached, nil
	}

	return verified, err == nil, err
}

// detachedSigningCertificates returns the certificates which can verify a detachedSignature. A fingerprint
// selects from the certificates in the metadata, because a query has no certificate and the KeyInfo of a
// form, which is optional, is not read.
//
//nolint:gocyclo // Complexity is inherent to the specification being implemented.
func (sp *Provider) detachedSigningCertificates(ctx context.Context) ([]*x509.Certificate, error) {
	hasFingerprint := sp.Config.GetIDPCertificateFingerprint(ctx) != nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) != nil

	if _, err := sp.CurrentIDPMetadata(ctx); err != nil {
		return nil, fmt.Errorf("cannot validate signature: %w", err)
	}

	switch {
	case sp.Config.GetIDPCertificate(ctx) != nil && sp.Config.GetIDPCertificateFingerprint(ctx) == nil && sp.Config.GetIDPCertificateFingerprintAlgorithm(ctx) == nil:
		certificate, err := samlcore.ParseCert(*sp.Config.GetIDPCertificate(ctx))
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

// validateLogoutResponse validates the LogoutResponse fields. Returns a nil error if the LogoutResponse is valid. A signed
// one is recorded once every check of the message itself has passed, also if its status is a failure.
func (sp *Provider) validateLogoutResponse(ctx context.Context, resp *saml.LogoutResponse, signed bool, possibleRequestIDs []string) error {
	if err := checkAnswerVersion("logout response", resp.Version); err != nil {
		return err
	}

	if resp.Destination != samlcore.UrlString(sp.Config.GetSloURL(ctx)) {
		return responseFailure(saml.ErrDestinationMismatch, fmt.Errorf("`Destination` does not match SloURL (expected %q)", samlcore.UrlString(sp.Config.GetSloURL(ctx))))
	}

	if err := sp.checkResponseInstant(ctx, "response", resp.IssueInstant.Time, sp.now(ctx)); err != nil {
		return err
	}

	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return responseFailure(saml.ErrServerError, err)
	}

	if resp.Issuer == nil || resp.Issuer.Value != metadata.EntityID {
		return responseFailure(saml.ErrIssuerMismatch, fmt.Errorf("issuer does not match the IDP metadata (expected %q)", metadata.EntityID))
	}

	if err := checkAnswerIssuerFormat("the logout response", resp.Issuer); err != nil {
		return err
	}

	// Logout is always in response to a request, so unlike a Response there is no unsolicited form.
	if !answersRequest(resp.InResponseTo, possibleRequestIDs) {
		return responseFailure(saml.ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match any of the possible request IDs (expected %v)", possibleRequestIDs))
	}

	if signed {
		if err := sp.checkLogoutResponseReplay(ctx, resp); err != nil {
			return replayFailure(err)
		}
	}

	if resp.Status.StatusCode.Value != saml.StatusSuccess {
		return fmt.Errorf("status code was not %s: %w", saml.StatusSuccess, saml.StatusErrorFromStatus(resp.Status))
	}

	return nil
}

// receivedChildren returns the children of coveredEl with the namespace and tag, and the same elements as they were
// received. coveredEl is receivedEl, or the content of it that a signature covers.
//
// A signature on a child has to be verified as it was received. Exclusive canonicalization, which the content that a
// signature covers is the output of, leaves out a namespace declaration that no name uses, but the signature of a child
// may cover one that is declared outside the child, with inclusive canonicalization or a PrefixList (Exclusive XML
// Canonicalization §3). Canonicalization keeps every element and their order, so the children match by position.
func receivedChildren(coveredEl, receivedEl *etree.Element, childNS, childTag string) (covered, received []*etree.Element, err error) {
	if covered, err = xmlutil.FindChildren(coveredEl, childNS, childTag); err != nil {
		return nil, nil, err
	}

	if received, err = xmlutil.FindChildren(receivedEl, childNS, childTag); err != nil {
		return nil, nil, err
	}

	if len(covered) != len(received) {
		return nil, nil, fmt.Errorf("the signature of the %s covers %d of its %d %s elements", receivedEl.Tag, len(covered), len(received), childTag)
	}

	return covered, received, nil
}
