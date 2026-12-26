// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/xmlutil"
)

// soapFault is a SOAP 1.1 Fault.
type soapFault struct {
	// Code is the local name of the fault code: Client, Server or MustUnderstand. It is written as soapenv:<Code>.
	Code string

	// String is the faultstring. It is a fixed constant, never the text of a Go error.
	String string
}

// soapRequest is a parsed SOAP 1.1 request.
type soapRequest struct {
	Envelope *etree.Document
	Headers  []*etree.Element // Children of Header.
	Body     []byte           // The single SAML message, serialized standalone with its in-scope namespaces.
	Message  *etree.Element   // Root of Body re-parsed.
}

// readSOAPRequest reads a POSTed SOAP request. The method is checked by the caller.
func readSOAPRequest(r *http.Request, understood ...xml.Name) (*soapRequest, *soapFault) {
	req, err := readSOAPRequestError(r, understood)
	if err == nil {
		return req, nil
	}

	if errors.Is(err, errSOAPMustUnderstand) {
		return nil, &soapFault{Code: "MustUnderstand", String: soapFaultStringMustUnderstand}
	}

	return nil, &soapFault{Code: "Client", String: soapFaultStringEnvelope}
}

func readSOAPRequestError(r *http.Request, understood []xml.Name) (*soapRequest, error) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "text/xml" {
		return nil, errSOAPContentType
	}

	buf, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, soapMaxMessageSize))
	if err != nil {
		return nil, errSOAPReadFailed
	}

	envelope, headers, message, err := parseSOAPEnvelope(buf)
	if err != nil {
		return nil, err
	}

	for _, header := range headers {
		if soapHeaderMustBeUnderstood(header, understood) {
			return nil, errSOAPMustUnderstand
		}
	}

	out := etreeutils.NewDocumentWithRoot(message)

	body, err := out.WriteToBytes()
	if err != nil {
		return nil, errSOAPSerialize
	}

	parsed := etree.NewDocument()

	if err = parsed.ReadFromBytes(body); err != nil || parsed.Root() == nil {
		return nil, errSOAPNotXML
	}

	return &soapRequest{Envelope: envelope, Headers: headers, Body: body, Message: parsed.Root()}, nil
}

// receiveSOAPRequest answers a non-POST with 405 and a bad envelope with a fault, and returns false in both
// cases, which it reports as the failure of the operation of the kind. These are the errors of SOAP itself,
// which SAMLBind §3.2.3.3 has answered with a fault, before there is a SAML message to answer with a status.
func (idp *IdentityProvider) receiveSOAPRequest(w http.ResponseWriter, r *http.Request, kind EventKind, understood ...xml.Name) (*soapRequest, bool) {
	if r.Method != http.MethodPost {
		idp.observe(r, requestState{}.event(kind, ErrMalformedRequest.WithHTTPStatus(http.StatusMethodNotAllowed).
			WithDebug("failed to read SOAP request: the method is not POST")))

		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)

		return nil, false
	}

	req, fault := readSOAPRequest(r, understood...)
	if fault != nil {
		// The faultstring is one of the constants of this file, and holds nothing of the request.
		idp.observe(r, requestState{}.event(kind, ErrMalformedRequest.WithDebug("failed to read SOAP request: "+fault.String)))

		writeSOAPFault(w, fault)

		return nil, false
	}

	idp.traceReceived(r, SOAPBinding, req.Body)

	return req, true
}

func writeSOAPDocument(w http.ResponseWriter, status int, doc *etree.Document) error {
	buf, err := doc.WriteToBytes()
	if err != nil {
		return fmt.Errorf("failed to serialize SOAP envelope: %w", err)
	}

	return writeSOAPBytes(w, status, buf)
}

// writeSOAPBytes writes a serialized SOAP envelope.
func writeSOAPBytes(w http.ResponseWriter, status int, buf []byte) error {
	// SAMLBind §3.2.3.2 recommends more of a responder over SOAP than §3.4.5.1 and §3.5.5.1 do of the other bindings.
	setNoCacheHeaders(w)
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate, private")
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(status)

	//nolint:gosec // G705: the body is serialized XML, whose values are escaped, and the media type is not one of a page.
	_, err := w.Write(buf)

	return err
}

// writeSOAPResponse writes a 200 SOAP envelope carrying the header blocks, if any, and the message.
func writeSOAPResponse(w http.ResponseWriter, headers []*etree.Element, message *etree.Element) error {
	return writeSOAPDocument(w, http.StatusOK, xmlutil.NewSOAPMessage(headers, message))
}

// writeSOAPFault writes a 500 SOAP envelope carrying the fault.
func writeSOAPFault(w http.ResponseWriter, fault *soapFault) {
	doc, envelope := xmlutil.NewSOAPEnvelope()

	el := envelope.CreateElement("soapenv:Body").CreateElement("soapenv:Fault")
	el.CreateElement("faultcode").SetText("soapenv:" + fault.Code)
	el.CreateElement("faultstring").SetText(fault.String)

	if err := writeSOAPDocument(w, http.StatusInternalServerError, doc); err != nil {
		http.Error(w, soapFaultStringProcessing, http.StatusInternalServerError)
	}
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
func (idp *IdentityProvider) verifySOAPRequester(r *http.Request, message *etree.Element, issuer string) (*EntityDescriptor, *etree.Element, error) {
	metadata, err := idp.serviceProvider(r, issuer)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, ErrUnknownServiceProvider.WithDebug("the service provider is unknown").WithWrap(err)
	} else if err != nil {
		return nil, nil, ErrServerError.WithDebugf("cannot find the service provider: %s", err).WithWrap(err)
	}

	signatureEl, err := findChild(message, "http://www.w3.org/2000/09/xmldsig#", "Signature")
	if err != nil {
		return nil, nil, ErrInvalidSignature.WithDebugError(err)
	}

	if signatureEl == nil {
		if err = idp.authenticateSOAPTransport(r, metadata); err != nil {
			return nil, nil, err
		}

		return metadata, message, nil
	}

	keys, err := serviceProviderSigningKeys(metadata)
	if err != nil {
		return nil, nil, ErrServerError.WithDebugError(err)
	}

	if len(keys) == 0 {
		return nil, nil, ErrInvalidSignature.WithDebug("the message is signed but the service provider has no signing key")
	}

	// A list that can't be used is a fault of the identity provider, and not of the requester.
	policy, err := idp.signaturePolicy(requestContext(r), metadata)
	if err != nil {
		return nil, nil, ErrServerError.WithDebugError(err)
	}

	verified, err := sigverify.VerifyEnveloped(message, keys, policy)
	if err != nil {
		return nil, nil, ErrInvalidSignature.WithDebugf("invalid message signature: %s", err).WithWrap(err)
	}

	return metadata, verified, nil
}

// authenticateSOAPTransport authenticates the service provider of metadata as the sender of r, a request whose
// message is not signed, with the SOAPRequesterAuthenticator. The errors are those of verifySOAPRequester.
func (idp *IdentityProvider) authenticateSOAPTransport(r *http.Request, metadata *EntityDescriptor) error {
	ctx := requestContext(r)

	authenticator := idp.Config.GetSOAPRequesterAuthenticator(ctx)
	if authenticator == nil {
		return ErrSignatureRequired.WithDebug("the message is not signed")
	}

	authenticated, err := authenticator.AuthenticateSOAPRequester(ctx, r, metadata)
	if err != nil {
		return ErrServerError.WithDebugf("cannot authenticate the requester: %s", err).WithWrap(err)
	}

	if !authenticated {
		return ErrSignatureRequired.WithDebug("the message is not signed, and its transport doesn't authenticate the requester")
	}

	return nil
}
