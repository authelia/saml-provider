package saml

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
)

// signableMessage is a protocol message that is signed with an enveloped signature.
type signableMessage interface {
	Element() *etree.Element
	setSignature(signature *etree.Element)
}

// signMessageEnveloped signs message with an enveloped signature and returns its element, for a binding which
// carries the signature in the message.
func signMessageEnveloped(signingContext *dsig.SigningContext, message signableMessage) (*etree.Element, error) {
	signedEl, err := signingContext.SignEnveloped(message.Element())
	if err != nil {
		return nil, err
	}

	// SAMLCore requires the signature to follow the Issuer, rather than come last.
	message.setSignature(signedEl.ChildElements()[len(signedEl.ChildElements())-1])

	return message.Element(), nil
}

// checkTrust makes the checks on the identity of a request that are needed before its issuer can be looked up,
// which are those of checkIdentity and that its Issuer is of the entity format. Nothing in the request is acted on
// before these pass.
func (h *RequestAbstractType) checkTrust() error {
	if err := h.checkIdentity(); err != nil {
		return err
	}

	// SAMLProfiles §4.5.4.1.
	return checkIssuerFormat("request", h.Issuer)
}

// checkIdentity checks that a request has a valid ID and an Issuer, which every request needs before its issuer
// can be looked up.
func (h *RequestAbstractType) checkIdentity() error {
	if !isValidAuthnRequestID(h.ID) {
		// The value is not included: it is arbitrary text of a request that is not authenticated.
		return errors.New("invalid request ID")
	}

	if h.Issuer == nil || h.Issuer.Value == "" {
		return errors.New("request has no issuer")
	}

	return nil
}

// checkIssuerFormat returns an error if the Issuer of a message, which what names in the error, has a Format other
// than that of an entity, which is also the Format of an Issuer that has none (SAMLCore §2.2.5). The profiles for
// single sign-on, single logout, artifact resolution and name identifier management each require this of their
// messages (SAMLProfiles §4.1.4.1, §4.4.4.1, §4.4.4.2, §4.5.4.1, §4.5.4.2 and §5.4.1). That of the assertion query
// and request protocol doesn't require it of a request (SAMLProfiles §6.4.1). White space around the Format is not
// part of it, as it is an anyURI.
func checkIssuerFormat(what string, issuer *Issuer) error {
	if format := strings.Trim(issuer.Format, " \t\r\n"); format != "" && format != string(EntityNameIDFormat) {
		return fmt.Errorf("%s has an issuer which is not of the entity format", what)
	}

	return nil
}

// checkRequestStage makes the checks on the content of a request that are reported to the requester as a SAML
// status: its version, its age, and its Destination, which must be the endpoint when it is present. The request
// must have been verified, and the error is a StatusError.
func (h *RequestAbstractType) checkRequestStage(skew clockSkew, maxAge time.Duration, now time.Time, endpoint string) error {
	if err := versionError(h.Version); err != nil {
		return err
	}

	if err := skew.checkIssueInstant("request", h.IssueInstant.Time, now, maxAge); err != nil {
		return ErrRequestNotCurrent.WithDebugError(err)
	}

	// SAMLBind §3.4.5.2 and §3.5.5.2 require the Destination of a signed message on the front channel, which
	// the caller has checked is present. SAMLBind §3.2 has no such requirement on SOAP, but a Destination that
	// is present must be this endpoint (SAMLCore §3.2.1).
	if h.Destination != "" && h.Destination != endpoint {
		return ErrDestinationMismatch.WithDebugf("expected destination to be %q, not %q", endpoint, untrustedValue(h.Destination))
	}

	return nil
}

// readFrontChannelRequest returns the SAMLRequest of r and its RelayState, with the signature that isn't in it if there
// is one, and its binding: HTTP-Redirect for a GET, and HTTP-POST or HTTP-POST-SimpleSign for a POST.
func readFrontChannelRequest(r *http.Request) (signature detachedSignature, binding string, err error) {
	switch r.Method {
	case http.MethodGet:
		signature.message, signature.relayState, signature.redirectQuery, err = readRedirectRequest(r.URL.RawQuery)

		return signature, HTTPRedirectBinding, err
	case http.MethodPost:
		posted, err := readPostedMessage(r, "SAMLRequest")

		return detachedSignature{simple: posted.signature, message: posted.buf, relayState: posted.relayState}, posted.binding(), err
	default:
		return detachedSignature{}, "", errors.New("method not allowed")
	}
}

// verifyFrontChannelRequester looks up the service provider issuer and verifies the signature of the message
// root, which is required: in the query on the HTTP-Redirect binding, enveloped on HTTP-POST, and in the form on
// HTTP-POST-SimpleSign, where it may be enveloped as well. It returns the
// metadata and the element that the signature covers. The errors are those of verifySOAPRequester. Nothing can
// be answered to a requester that isn't verified, so on the front channel they are answered with HTTP.
func (idp *IdentityProvider) verifyFrontChannelRequester(r *http.Request, root *etree.Element, detached detachedSignature, issuer string) (*EntityDescriptor, *etree.Element, error) {
	metadata, err := idp.serviceProvider(r, issuer)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, ErrUnknownServiceProvider.WithDebugf("cannot handle request from unknown service provider %s", untrustedValue(issuer))
	} else if err != nil {
		return nil, nil, ErrServerError.WithDebugf("cannot find service provider: %s", err).WithWrap(err)
	}

	signatureEl, err := findChild(root, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return nil, nil, ErrInvalidSignature.WithDebugError(err)
	}

	if !detached.present() && signatureEl == nil {
		return nil, nil, ErrSignatureRequired.WithDebug("request is not signed")
	}

	keys, err := serviceProviderSigningKeys(metadata)
	if err != nil {
		return nil, nil, ErrServerError.WithDebugError(err)
	}

	if len(keys) == 0 {
		return nil, nil, ErrInvalidSignature.WithDebug("request is signed but the service provider has no signing key")
	}

	// A list that can't be used is a fault of the identity provider, and not of the requester.
	policy, err := idp.signaturePolicy(requestContext(r))
	if err != nil {
		return nil, nil, ErrServerError.WithDebugError(err)
	}

	var verified *etree.Element

	if detached.present() {
		if err = detached.verify("SAMLRequest", keys, policy); err != nil {
			return nil, nil, ErrInvalidSignature.WithDebugf("invalid request signature: %s", err).WithWrap(err)
		}

		// A signature in the query or the form covers the whole message.
		verified = root
	}

	if signatureEl != nil {
		if verified, err = verifyEnvelopedSignature(root, keys, policy); err != nil {
			return nil, nil, ErrInvalidSignature.WithDebugf("invalid request signature: %s", err).WithWrap(err)
		}
	}

	return metadata, verified, nil
}

// parseRequestRoot returns the root element of the request in buf, which must be the protocol element named
// tag.
func parseRequestRoot(buf []byte, tag string) (*etree.Element, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(buf); err != nil {
		return nil, err
	}

	root := doc.Root()
	if root == nil {
		return nil, errors.New("request has no root element")
	}

	if root.Tag != tag || root.NamespaceURI() != samlProtocolNS {
		return nil, fmt.Errorf("request is not a %s", tag)
	}

	return root, nil
}

// manageNameIDResponseEndpoint returns the ManageNameIDService of the service provider to deliver a response to
// on the front channel (SAMLProfiles §4.5.3.2). It prefers the binding of the request, and otherwise
// HTTP-Redirect, then HTTP-POST and then HTTP-POST-SimpleSign, which are the only bindings supported. An endpoint whose response location
// is insecure, as described by AllowInsecureServiceProviderEndpoints, is skipped.
func (idp *IdentityProvider) manageNameIDResponseEndpoint(ctx context.Context, metadata *EntityDescriptor, binding string) (*Endpoint, error) {
	var insecure error

	for _, binding := range []string{binding, HTTPRedirectBinding, HTTPPostBinding, HTTPPostSimpleSignBinding} {
		for i := range metadata.SPSSODescriptors {
			endpoints := metadata.SPSSODescriptors[i].ManageNameIDServices

			for j := range endpoints {
				if endpoints[j].Binding != binding {
					continue
				}

				if err := idp.CheckServiceProviderEndpoint(ctx, endpointResponseLocation(endpoints[j])); err != nil {
					insecure = err

					continue
				}

				return &endpoints[j], nil
			}
		}
	}

	if insecure != nil {
		return nil, fmt.Errorf("service provider %s has no secure ManageNameIDService: %w", metadata.EntityID, insecure)
	}

	return nil, fmt.Errorf("service provider %s has no ManageNameIDService with a supported binding", metadata.EntityID)
}

// writeFrontChannelResponse sends the signed message to destination through the browser, as a SAMLResponse on
// binding. On the HTTP-Redirect binding the signature is in the query, as SAMLBind §3.4.4.1 requires, and on
// the HTTP-POST binding it is enveloped. On the HTTP-POST-SimpleSign binding there is one in the form as well as the
// enveloped one. The destination must be an endpoint from metadata which passed CheckServiceProviderEndpoint. It is
// signed with the algorithms that the IssuancePolicy gives for the service provider with that metadata.
func (idp *IdentityProvider) writeFrontChannelResponse(w http.ResponseWriter, r *http.Request, metadata *EntityDescriptor, exchange *signingExchange, binding, destination, relayState string, message signableMessage) error {
	signingContext, err := idp.exchangeSigningContext(r, metadata, exchange)
	if err != nil {
		return err
	}

	switch binding {
	case HTTPRedirectBinding:
		el := message.Element()

		u, err := redirectURLWithContext(destination, "SAMLResponse", el, relayState, signingContext)
		if err != nil {
			return err
		}

		idp.traceSent(r, HTTPRedirectBinding, traceEntityID(metadata), el, nil)

		setNoCacheHeaders(w)
		http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // G710: the location is from the service provider metadata, not the request.

		return nil
	case HTTPPostBinding, HTTPPostSimpleSignBinding:
		el, err := signMessageEnveloped(signingContext, message)
		if err != nil {
			return err
		}

		return idp.writeResponseForm(w, r, traceEntityID(metadata), signingContext, binding, destination, relayState, el)
	default:
		return fmt.Errorf("unsupported binding %s", binding)
	}
}

// writeSOAPMessage answers the SOAP request r on w with the signed message in a SOAP envelope. It is signed with
// the algorithms that the IssuancePolicy gives for the service provider with that metadata, which is nil if the
// requester isn't known.
func (idp *IdentityProvider) writeSOAPMessage(w http.ResponseWriter, r *http.Request, metadata *EntityDescriptor, exchange *signingExchange, message signableMessage) error {
	signingContext, err := idp.exchangeSigningContext(r, metadata, exchange)
	if err != nil {
		return err
	}

	el, err := signMessageEnveloped(signingContext, message)
	if err != nil {
		return err
	}

	return idp.writeTracedSOAPResponse(w, r, traceEntityID(metadata), el, nil)
}

// requestSubject is the principal that a request about a name identifier names.
type requestSubject struct {
	// NameID is the identifier, decrypted if the request held an EncryptedID. It is a random identifier that
	// was never issued when the subject is Unidentified.
	NameID *NameID

	// Encrypted is whether the request held an EncryptedID.
	Encrypted bool

	// Unidentified is whether the identifier can't be one that the identity provider shares with the
	// requester: an EncryptedID that couldn't be decrypted, or an identifier of another service provider, of
	// another identity provider, or of a format that the protocol isn't used with.
	Unidentified bool
}

// identifySubject returns the principal that the verified request element names with a NameID or an EncryptedID
// (SAMLCore §3.6.1, §3.8.1). It must only run once the signature is verified, as the EncryptedID is taken from the
// content that the signature covers and decrypted with the key of the identity provider: SAMLCore §6.2 has the
// requester encrypt and then sign, and errata E93 has the receiver require integrity protection before it
// processes encrypted data. nameID is the NameID unmarshalled from that element.
//
// A request with no identifier or more than one, or with a NameID that has no value, is an error with a
// Requester status and RequestDenied, and one with a BaseID, which is not supported, is RequestUnsupported.
// Every other reason for which the identifier is not one that the requester shares with the identity provider
// is not an error: the subject is Unidentified, with a random NameID, and the reason is only reported to the Observer. All of them
// are then answered alike, as an unknown principal, because an answer which tells the requester that an
// EncryptedID was decrypted, or what it held, would let it use the identity provider to learn about a ciphertext
// that it didn't make (errata E93), as IdpLogoutRequest.Unidentified describes.
func (idp *IdentityProvider) identifySubject(r *http.Request, verified *etree.Element, nameID *NameID, metadata *EntityDescriptor, allowTransient bool) (requestSubject, error) {
	var count [3]int

	for i, tag := range []string{"NameID", "EncryptedID", "BaseID"} {
		els, err := findChildren(verified, samlAssertionNamespace, tag)
		if err != nil {
			return requestSubject{}, ErrRequestDenied.WithDebugError(err)
		}

		count[i] = len(els)
	}

	switch {
	case count[2] != 0:
		return requestSubject{}, ErrRequestUnsupported.WithDebug("request identifies the principal with a BaseID, which is not supported")
	case count[0]+count[1] != 1:
		return requestSubject{}, ErrRequestDenied.WithDebug("request does not have exactly one of a NameID and an EncryptedID")
	}

	subject := requestSubject{NameID: nameID, Encrypted: count[1] == 1}

	var reason error

	if subject.Encrypted {
		encryptedIDEl, err := findOneChild(verified, samlAssertionNamespace, "EncryptedID")
		if err != nil {
			return requestSubject{}, ErrRequestDenied.WithDebugError(err)
		}

		decrypter, err := idp.elementDecrypter(requestContext(r))
		if err == nil {
			subject.NameID, err = decrypter.decryptNameID(encryptedIDEl)
		}

		if err != nil {
			reason = fmt.Errorf("cannot decrypt the EncryptedID: %w", err)
		}
	} else if nameID == nil || nameID.Value == "" {
		return requestSubject{}, ErrRequestDenied.WithDebug("request has a NameID with no value")
	}

	if reason == nil {
		reason = idp.checkSubjectNameID(r, subject.NameID, metadata, allowTransient)
	}

	if reason != nil {
		idp.observe(r, requestState{serviceProvider: metadata.EntityID, verified: true, respondable: true}.warning(EventPrincipalUnidentified,
			ErrUnknownPrincipal.WithDebugf("the principal of the request is not identified: %s", reason).WithWrap(reason)))

		// The stand-in is 256 bits from RandReader, so it is not the identifier of anyone.
		subject.Unidentified = true
		subject.NameID = &NameID{
			Format: string(TransientNameIDFormat),
			Value:  base64.RawURLEncoding.EncodeToString(randomBytes(32)),
		}
	}

	return subject, nil
}

// checkSubjectNameID returns an error unless nameID can be an identifier that the identity provider shares with
// the service provider whose metadata is given.
//
//   - Its Format must not be transient unless allowTransient: errata E12 has the Name Identifier Management
//     protocol never used with a transient identifier (SAMLCore §3.6).
//   - Its SPNameQualifier, if present, must name the service provider or an affiliation that it is a member of
//     (SAMLCore §3.6.3, §8.3.7).
//   - The NameQualifier of a persistent identifier, if present, must name the identity provider, which created
//     it (SAMLCore §3.6.3, §8.3.7).
//
// An omitted qualifier is accepted: SAMLCore §3.6.3 allows it, though it is not recommended.
func (idp *IdentityProvider) checkSubjectNameID(r *http.Request, nameID *NameID, metadata *EntityDescriptor, allowTransient bool) error {
	if !allowTransient && nameID.Format == string(TransientNameIDFormat) {
		return errors.New("the NameID is of the transient format")
	}

	if nameID.Format == string(EncryptedNameIDFormat) {
		return errors.New("the NameID is of the encrypted format, which is not a format of an identifier")
	}

	if q := nameID.SPNameQualifier; q != "" && q != metadata.EntityID {
		if err := idp.checkAffiliation(r, metadata.EntityID, q); err != nil {
			return fmt.Errorf("the NameID has the SPNameQualifier of another service provider: %w", err)
		}
	}

	if q := nameID.NameQualifier; q != "" && nameID.Format == string(PersistentNameIDFormat) && q != idp.entityID(requestContext(r)) {
		return errors.New("the NameID has the NameQualifier of another identity provider")
	}

	return nil
}

// isAuthenticatedEncryption reports whether the EncryptedData of encryptedEl is encrypted with a block cipher in
// GCM mode, which protects the integrity of what it encrypts, unlike one in CBC mode (errata E93). The EncryptedData
// is found as elementDecrypter.decrypt finds it, by its namespace, so that it is the one which is decrypted and not
// an element of another namespace with the same name before it.
func isAuthenticatedEncryption(encryptedEl *etree.Element) bool {
	encryptedDataEl, err := findOneChild(encryptedEl, xmlencNamespace, "EncryptedData")

	return err == nil && isAuthenticatedEncryptionData(encryptedDataEl)
}

// isAuthenticatedEncryptionData reports whether encryptedDataEl, an EncryptedData, names a block cipher in GCM mode
// as its EncryptionMethod, which is found as xmlenc.Decrypt finds it.
func isAuthenticatedEncryptionData(encryptedDataEl *etree.Element) bool {
	methodEl := encryptedDataEl.FindElement("./EncryptionMethod")

	return methodEl != nil && strings.HasSuffix(methodEl.SelectAttrValue("Algorithm", ""), "-gcm")
}

// checkReplay consumes the ID of the request in the ReplayStore of idp, for the kind of the message. It must be
// the last check of the request, once it is verified, so that only a registered service provider can add to the
// store. The ID is recorded until the request would be refused for its age, which is MaxIssueDelay and
// MaxClockSkew after its IssueInstant, and MaxClockSkew longer. The error is a StatusError, as
// IdentityProvider.checkReplay describes.
func (h *RequestAbstractType) checkReplay(idp *IdentityProvider, r *http.Request, kind string) error {
	return idp.checkReplay(requestContext(r), kind, h.Issuer.Value, h.ID, h.IssueInstant.Add(idp.maxIssueDelay(requestContext(r))))
}
