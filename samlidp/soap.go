// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"encoding/xml"
	"errors"
	"net/http"
	"os"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sigverify"
)

// receiveSOAPRequest answers a non-POST with 405 and a bad envelope with a fault, and returns false in both
// cases, which it reports as the failure of the operation of the kind. These are the errors of SOAP itself,
// which SAMLBind §3.2.3.3 has answered with a fault, before there is a SAML message to answer with a status.
func (idp *Provider) receiveSOAPRequest(w http.ResponseWriter, r *http.Request, kind saml.EventKind, understood ...xml.Name) (*samlcore.SoapRequest, bool) {
	// ASVS v5.0.0-4.1.4, v5.0.0-3.5.3: only POST is accepted.
	if r.Method != http.MethodPost {
		// ASVS v5.0.0-16.3.3: a request that is refused is reported to the Observer with the reason.
		idp.observe(r, samlcore.RequestState{}.Event(kind, saml.ErrMalformedRequest.WithHTTPStatus(http.StatusMethodNotAllowed).
			WithDebug("failed to read SOAP request: the method is not POST")))

		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)

		return nil, false
	}

	req, fault := samlcore.ReadSOAPRequest(r, understood...)
	if fault != nil {
		// The faultstring is one of the constants of this file, and holds nothing of the request.
		idp.observe(r, samlcore.RequestState{}.Event(kind, saml.ErrMalformedRequest.WithDebug("failed to read SOAP request: "+fault.String)))

		// ASVS v5.0.0-16.5.1: the fault has a fixed text, and holds nothing of the error.
		samlcore.WriteSOAPFault(w, fault)

		return nil, false
	}

	idp.traceReceived(r, saml.SOAPBinding, req.Body)

	return req, true
}

// verifySOAPRequester looks up the service provider issuer and authenticates it as the sender of message. It
// returns the metadata and the element that is authenticated. Every error is a StatusError:
// ErrUnknownServiceProvider, ErrSignatureRequired or ErrInvalidSignature, which are all Requester with
// RequestDenied, and ErrServerError, which is Responder, for any other failure.
//
// The profiles on the SOAP binding have the requester authenticate itself and protect the integrity of the message
// either by signing it or by a mechanism of the binding (SAMLProf §4.4.4.1, §4.5.4.1, §5.4.1, §6.4.1 and §7.4.1),
// such as TLS (SAMLBind §3.1.2.2, §3.1.2.3). A message with an enveloped signature is verified against the signing
// keys of the service provider, and the element is the one the signature covers; the SOAPRequesterAuthenticator is
// not asked about it, so a signature that fails is never made up for by the transport. A message without one is
// refused as one that must be signed, unless the SOAPRequesterAuthenticator authenticates its transport, and the
// element is then the whole message. The requester is not established when one of these errors is returned, so the
// answer has its status codes and nothing else, as requestState describes: the three errors of the requester are
// then the same answer, and nothing tells whether an entity ID is that of a service provider.
//
// ASVS v5.0.0-8.2.1, v5.0.0-16.5.1: every service on the SOAP binding is only for a service provider that is known and
// authenticated, and one that is not is answered alike whatever the reason.
func (idp *Provider) verifySOAPRequester(r *http.Request, message *etree.Element, issuer string) (*saml.EntityDescriptor, *etree.Element, error) {
	metadata, err := idp.serviceProvider(r, issuer)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, saml.ErrUnknownServiceProvider.WithDebug("the service provider is unknown").WithWrap(err)
	} else if err != nil {
		return nil, nil, saml.ErrServerError.WithDebugf("cannot find the service provider: %s", err).WithWrap(err)
	}

	signatureEl, err := samlcore.FindChild(message, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return nil, nil, saml.ErrInvalidSignature.WithDebugError(err)
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-4.1.5: a message without a signature is refused, unless the SOAPRequesterAuthenticator
	// authenticates its transport.
	if signatureEl == nil {
		if err = idp.authenticateSOAPTransport(r, metadata); err != nil {
			return nil, nil, err
		}

		return metadata, message, nil
	}

	keys, err := serviceProviderSigningKeys(metadata)
	if err != nil {
		return nil, nil, saml.ErrServerError.WithDebugError(err)
	}

	if len(keys) == 0 {
		return nil, nil, saml.ErrInvalidSignature.WithDebug("the message is signed but the service provider has no signing key")
	}

	// A list that can't be used is a fault of the identity provider, and not of the requester.
	//
	// ASVS v5.0.0-9.1.2, v5.0.0-9.1.3: a signature is only accepted with an allowed algorithm, and with a key of the
	// metadata, never one that the message brings.
	policy, err := idp.signaturePolicy(samlcore.RequestContext(r), metadata)
	if err != nil {
		return nil, nil, saml.ErrServerError.WithDebugError(err)
	}

	// ASVS v5.0.0-16.5.3: a signature that fails is an error, and the transport is not asked to make up for it.
	verified, err := sigverify.VerifyEnveloped(message, keys, policy)
	if err != nil {
		return nil, nil, saml.ErrInvalidSignature.WithDebugf("invalid message signature: %s", err).WithWrap(err)
	}

	return metadata, verified, nil
}

// authenticateSOAPTransport authenticates the service provider of metadata as the sender of r, a request whose
// message is not signed, with the SOAPRequesterAuthenticator. The errors are those of verifySOAPRequester.
func (idp *Provider) authenticateSOAPTransport(r *http.Request, metadata *saml.EntityDescriptor) error {
	ctx := samlcore.RequestContext(r)

	authenticator := idp.Config.GetSOAPRequesterAuthenticator(ctx)
	// ASVS v5.0.0-16.5.3, v5.0.0-9.1.1: without a SOAPRequesterAuthenticator, which is the default, nothing makes up
	// for a signature.
	if authenticator == nil {
		return saml.ErrSignatureRequired.WithDebug("the message is not signed")
	}

	authenticated, err := authenticator.AuthenticateSOAPRequester(ctx, r, metadata)
	if err != nil {
		return saml.ErrServerError.WithDebugf("cannot authenticate the requester: %s", err).WithWrap(err)
	}

	if !authenticated {
		return saml.ErrSignatureRequired.WithDebug("the message is not signed, and its transport doesn't authenticate the requester")
	}

	return nil
}
