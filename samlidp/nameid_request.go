// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlutil"
)

// checkRequestTrust makes the checks on the identity of a request that are needed before its issuer can be looked up,
// which are those of checkRequestIdentity and that its Issuer is of the entity format. Nothing in the request is acted
// on before these pass.
func checkRequestTrust(h *saml.RequestAbstractType) error {
	if err := checkRequestIdentity(h); err != nil {
		return err
	}

	// SAMLProfiles §4.5.4.1.
	return samlcore.CheckIssuerFormat("request", h.Issuer)
}

// checkRequestIdentity checks that a request has a valid ID and an Issuer, which every request needs before its issuer
// can be looked up.
//
// ASVS v5.0.0-2.2.1: the ID is validated against the characters and the length that are expected before it is used.
func checkRequestIdentity(h *saml.RequestAbstractType) error {
	if !samlcore.IsValidAuthnRequestID(h.ID) {
		// The value is not included: it is arbitrary text of a request that is not authenticated.
		return errors.New("invalid request ID")
	}

	if h.Issuer == nil || h.Issuer.Value == "" {
		return errors.New("request has no issuer")
	}

	return nil
}

// checkRequestHeaderStage makes the checks on the content of a request that are reported to the requester as a SAML
// status: its version, its age, and its Destination, which must be the endpoint when it is present. The request
// must have been verified, and the error is a StatusError.
func checkRequestHeaderStage(h *saml.RequestAbstractType, skew timeutil.Skew, maxAge time.Duration, now time.Time, endpoint string) error {
	if err := samlcore.VersionError(h.Version); err != nil {
		return err
	}

	// ASVS v5.0.0-9.2.1: a request is only accepted within the time after its IssueInstant that MaxIssueDelay allows.
	if err := skew.CheckIssueInstant("request", h.IssueInstant.Time, now, maxAge); err != nil {
		return saml.ErrRequestNotCurrent.WithDebugError(err)
	}

	// SAMLBind §3.4.5.2 and §3.5.5.2 require the Destination of a signed message on the front channel, which
	// the caller has checked is present. SAMLBind §3.2 has no such requirement on SOAP, but a Destination that
	// is present must be this endpoint (SAMLCore §3.2.1).
	//
	// ASVS v5.0.0-9.2.3: a request that was made for another endpoint than this one is refused.
	if h.Destination != "" && h.Destination != endpoint {
		return saml.ErrDestinationMismatch.WithDebugf("expected destination to be %q, not %q", endpoint, samlcore.UntrustedValue(h.Destination))
	}

	return nil
}

// readFrontChannelRequest returns the SAMLRequest of r and its RelayState, with the signature that isn't in it if there
// is one, and its binding: HTTP-Redirect for a GET, and HTTP-POST or HTTP-POST-SimpleSign for a POST.
func readFrontChannelRequest(r *http.Request) (signature samlcore.DetachedSignature, binding string, err error) {
	// ASVS v5.0.0-4.1.4: only GET and POST, the methods of the bindings, are accepted.
	switch r.Method {
	// MISS ASVS v5.0.0-3.5.3: an identifier should not be changed by a GET, a safe method. The HTTP-Redirect binding
	// requires one, there is no setting to refuse it, and the Sec-Fetch headers are not checked. The signature, which
	// is required, stands in for that.
	case http.MethodGet:
		signature.Message, signature.RelayState, signature.RedirectQuery, err = samlcore.ReadRedirectRequest(r.URL.RawQuery)

		return signature, saml.HTTPRedirectBinding, err
	case http.MethodPost:
		posted, err := samlcore.ReadPostedMessage(r, "SAMLRequest")

		return samlcore.DetachedSignature{Simple: posted.Signature, Message: posted.Buf, RelayState: posted.RelayState}, posted.Binding(), err
	default:
		return samlcore.DetachedSignature{}, "", errors.New("method not allowed")
	}
}

// verifyFrontChannelRequester looks up the service provider issuer and verifies the signature of the message
// root, which is required: in the query on the HTTP-Redirect binding, enveloped on HTTP-POST, and in the form on
// HTTP-POST-SimpleSign, where it may be enveloped as well. It returns the
// metadata and the element that the signature covers. The errors are those of verifySOAPRequester. Nothing can
// be answered to a requester that isn't verified, so on the front channel they are answered with HTTP.
func (idp *Provider) verifyFrontChannelRequester(r *http.Request, root *etree.Element, detached samlcore.DetachedSignature, issuer string) (*saml.EntityDescriptor, *etree.Element, error) {
	metadata, err := idp.serviceProvider(r, issuer)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, saml.ErrUnknownServiceProvider.WithDebugf("cannot handle request from unknown service provider %s", samlcore.UntrustedValue(issuer)).WithWrap(err)
	} else if err != nil {
		return nil, nil, saml.ErrServerError.WithDebugf("cannot find service provider: %s", err).WithWrap(err)
	}

	signatureEl, err := samlcore.FindChild(root, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return nil, nil, saml.ErrInvalidSignature.WithDebugError(err)
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-3.5.1, v5.0.0-4.1.5: a request without a signature is refused, so another site can't
	// forge one.
	if !detached.Present() && signatureEl == nil {
		return nil, nil, saml.ErrSignatureRequired.WithDebug("request is not signed")
	}

	keys, err := serviceProviderSigningKeys(metadata)
	if err != nil {
		return nil, nil, saml.ErrServerError.WithDebugError(err)
	}

	if len(keys) == 0 {
		return nil, nil, saml.ErrInvalidSignature.WithDebug("request is signed but the service provider has no signing key")
	}

	// A list that can't be used is a fault of the identity provider, and not of the requester.
	//
	// ASVS v5.0.0-9.1.2, v5.0.0-9.1.3: a signature is only accepted with an allowed algorithm, and with a key of the
	// metadata, never one that the message brings.
	policy, err := idp.signaturePolicy(samlcore.RequestContext(r), metadata)
	if err != nil {
		return nil, nil, saml.ErrServerError.WithDebugError(err)
	}

	var verified *etree.Element

	if detached.Present() {
		if err = detached.Verify("SAMLRequest", keys, policy); err != nil {
			return nil, nil, saml.ErrInvalidSignature.WithDebugf("invalid request signature: %s", err).WithWrap(err)
		}

		// A signature in the query or the form covers the whole message.
		verified = root
	}

	if signatureEl != nil {
		if verified, err = sigverify.VerifyEnveloped(root, keys, policy); err != nil {
			return nil, nil, saml.ErrInvalidSignature.WithDebugf("invalid request signature: %s", err).WithWrap(err)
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

	if root.Tag != tag || root.NamespaceURI() != xmlutil.SAMLProtocolNS {
		return nil, fmt.Errorf("request is not a %s", tag)
	}

	return root, nil
}

// manageNameIDResponseEndpoint returns the ManageNameIDService of the service provider to deliver a response to on the
// front channel (SAMLProfiles §4.5.3.2). It prefers the binding of the request, and otherwise HTTP-Redirect, then
// HTTP-POST and then HTTP-POST-SimpleSign, which are the only bindings supported. An endpoint whose response location
// is insecure, as described by AllowInsecureServiceProviderEndpoints, is skipped.
//
// ASVS v5.0.0-3.7.2, v5.0.0-12.2.1: the browser is only sent to an endpoint that the metadata of the service provider
// lists, and which uses TLS, unless it is on a loopback host or AllowInsecureServiceProviderEndpoints is set.
func (idp *Provider) manageNameIDResponseEndpoint(ctx context.Context, metadata *saml.EntityDescriptor, binding string) (*saml.Endpoint, error) {
	var insecure error

	for _, binding := range []string{binding, saml.HTTPRedirectBinding, saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding} {
		for i := range metadata.SPSSODescriptors {
			endpoints := metadata.SPSSODescriptors[i].ManageNameIDServices

			for j := range endpoints {
				if endpoints[j].Binding != binding {
					continue
				}

				if err := idp.CheckServiceProviderEndpoint(ctx, samlcore.EndpointResponseLocation(endpoints[j])); err != nil {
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
// the HTTP-POST binding it is enveloped, in the form that the MessageFormWriter or ResponseFormTemplate writes. On the
// HTTP-POST-SimpleSign binding there is one in the form as well as the enveloped one. The destination must be an
// endpoint from metadata which passed CheckServiceProviderEndpoint. It is signed with the algorithms that the
// IssuancePolicy gives for the service provider with that metadata. An error wraps ErrResponseNotBuilt if nothing was
// written.
func (idp *Provider) writeFrontChannelResponse(w http.ResponseWriter, r *http.Request, metadata *saml.EntityDescriptor, exchange *signingExchange, binding, destination, relayState string, message samlcore.SignableMessage) error {
	// ASVS v5.0.0-4.1.5: the response is signed on every binding, whatever protection the transport gives it.
	signingContext, err := idp.exchangeSigningContext(r, metadata, exchange)
	if err != nil {
		return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
	}

	switch binding {
	case saml.HTTPRedirectBinding:
		el := message.Element()

		u, err := samlcore.RedirectURLWithContext(destination, "SAMLResponse", el, relayState, signingContext)
		if err != nil {
			return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
		}

		idp.traceSent(r, saml.HTTPRedirectBinding, traceEntityID(metadata), el, nil)

		// ASVS v5.0.0-14.3.2: the redirect, which has the message in its location, must not be cached.
		samlcore.SetNoCacheHeaders(w)
		// MISS ASVS v5.0.0-3.4.1, v5.0.0-3.4.3, v5.0.0-3.4.4, v5.0.0-3.4.5, v5.0.0-3.4.6: every response should have
		// the HSTS, Content-Security-Policy with frame-ancestors, nosniff and Referrer-Policy headers. The redirect has
		// none of them, so the application has to add them.
		http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // G710: the location is from the service provider metadata, not the request.

		return nil
	case saml.HTTPPostBinding, saml.HTTPPostSimpleSignBinding:
		el, err := samlcore.SignMessageEnveloped(signingContext, message)
		if err != nil {
			return fmt.Errorf("%w: %w", saml.ErrResponseNotBuilt, err)
		}

		return idp.writeResponseForm(w, r, traceEntityID(metadata), signingContext, binding, destination, relayState, el)
	default:
		return fmt.Errorf("%w: unsupported binding %s", saml.ErrResponseNotBuilt, binding)
	}
}

// writeSOAPMessage answers the SOAP request r on w with the signed message in a SOAP envelope. It is signed with
// the algorithms that the IssuancePolicy gives for the service provider with that metadata, which is nil if the
// requester isn't known.
func (idp *Provider) writeSOAPMessage(w http.ResponseWriter, r *http.Request, metadata *saml.EntityDescriptor, exchange *signingExchange, message samlcore.SignableMessage) error {
	signingContext, err := idp.exchangeSigningContext(r, metadata, exchange)
	if err != nil {
		return err
	}

	el, err := samlcore.SignMessageEnveloped(signingContext, message)
	if err != nil {
		return err
	}

	return idp.writeTracedSOAPResponse(w, r, traceEntityID(metadata), el, nil)
}

// requestSubject is the principal that a request about a name identifier names.
type requestSubject struct {
	// NameID is the identifier, decrypted if the request held an EncryptedID. It is a random identifier that
	// was never issued when the subject is Unidentified.
	NameID *saml.NameID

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
// A request with no identifier or more than one, or with a NameID that has no value, is an error with a Requester
// status and RequestDenied, and one with a BaseID, which is not supported, is RequestUnsupported. Every other reason
// for which the identifier is not one that the requester shares with the identity provider is not an error: the subject
// is Unidentified, with a random NameID, and the reason is only reported to the Observer. All of them are then answered
// alike, as an unknown principal, because an answer which tells the requester that an EncryptedID was decrypted, or
// what it held, would let it use the identity provider to learn about a ciphertext that it didn't make (errata E93), as
// LogoutRequest.Unidentified describes.
func (idp *Provider) identifySubject(r *http.Request, verified *etree.Element, nameID *saml.NameID, metadata *saml.EntityDescriptor, allowTransient bool) (requestSubject, error) {
	var count [3]int

	for i, tag := range []string{"NameID", "EncryptedID", "BaseID"} {
		els, err := xmlutil.FindChildren(verified, xmlutil.SAMLAssertionNamespace, tag)
		if err != nil {
			return requestSubject{}, saml.ErrRequestDenied.WithDebugError(err)
		}

		count[i] = len(els)
	}

	switch {
	case count[2] != 0:
		return requestSubject{}, saml.ErrRequestUnsupported.WithDebug("request identifies the principal with a BaseID, which is not supported")
	// ASVS v5.0.0-2.2.3: a request must identify the principal in one way only, so that two identifiers can't
	// contradict each other.
	case count[0]+count[1] != 1:
		return requestSubject{}, saml.ErrRequestDenied.WithDebug("request does not have exactly one of a NameID and an EncryptedID")
	}

	subject := requestSubject{NameID: nameID, Encrypted: count[1] == 1}

	var reason error

	if subject.Encrypted {
		encryptedIDEl, err := xmlutil.FindOneChild(verified, xmlutil.SAMLAssertionNamespace, "EncryptedID")
		if err != nil {
			return requestSubject{}, saml.ErrRequestDenied.WithDebugError(err)
		}

		decrypter, err := idp.elementDecrypter(samlcore.RequestContext(r))
		if err == nil {
			subject.NameID, err = decrypter.DecryptNameID(encryptedIDEl)
		}

		if err != nil {
			reason = fmt.Errorf("cannot decrypt the EncryptedID: %w", err)
		}
	} else if nameID == nil || nameID.Value == "" {
		return requestSubject{}, saml.ErrRequestDenied.WithDebug("request has a NameID with no value")
	}

	if reason == nil {
		reason = idp.checkSubjectNameID(r, subject.NameID, metadata, allowTransient)
	}

	if reason != nil {
		// ASVS v5.0.0-11.2.5, v5.0.0-16.3.3: the reason is only reported to the Observer, and every identifier that is
		// not one of the requester is answered alike, which leaves it no oracle.
		idp.observe(r, samlcore.RequestState{ServiceProvider: metadata.EntityID, Verified: true, Respondable: true}.Warning(saml.EventPrincipalUnidentified,
			saml.ErrUnknownPrincipal.WithDebugf("the principal of the request is not identified: %s", reason).WithWrap(reason)))

		// The stand-in is 256 bits from RandReader, so it is not the identifier of anyone.
		subject.Unidentified = true
		// ASVS v5.0.0-11.5.1: the stand-in is 256 bits from a CSPRNG, and at least 128 are required.
		subject.NameID = &saml.NameID{
			Format: string(saml.TransientNameIDFormat),
			Value:  base64.RawURLEncoding.EncodeToString(samlcore.RandomBytes(32)),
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
//
// ASVS v5.0.0-8.2.2: a service provider may not use an identifier that is qualified for another one, or by another
// identity provider.
func (idp *Provider) checkSubjectNameID(r *http.Request, nameID *saml.NameID, metadata *saml.EntityDescriptor, allowTransient bool) error {
	if !allowTransient && nameID.Format == string(saml.TransientNameIDFormat) {
		return errors.New("the NameID is of the transient format")
	}

	if nameID.Format == string(saml.EncryptedNameIDFormat) {
		return errors.New("the NameID is of the encrypted format, which is not a format of an identifier")
	}

	if q := nameID.SPNameQualifier; q != "" && q != metadata.EntityID {
		if err := idp.checkAffiliation(r, metadata.EntityID, q); err != nil {
			return fmt.Errorf("the NameID has the SPNameQualifier of another service provider: %w", err)
		}
	}

	if q := nameID.NameQualifier; q != "" && nameID.Format == string(saml.PersistentNameIDFormat) && q != idp.entityID(samlcore.RequestContext(r)) {
		return errors.New("the NameID has the NameQualifier of another identity provider")
	}

	return nil
}

// checkRequestHeaderReplay consumes the ID of the request in the ReplayStore of idp, for the kind of the message. It
// must be the last check of the request, once it is verified, so that only a registered service provider can add to the
// store. The ID is recorded until the request would be refused for its age, which is MaxIssueDelay and MaxClockSkew
// after its IssueInstant, and MaxClockSkew longer. The error is a StatusError, as Provider.checkReplay describes.
func checkRequestHeaderReplay(h *saml.RequestAbstractType, idp *Provider, r *http.Request, kind string) error {
	return idp.checkReplay(samlcore.RequestContext(r), kind, h.Issuer.Value, h.ID, h.IssueInstant.Add(idp.maxIssueDelay(samlcore.RequestContext(r))))
}
