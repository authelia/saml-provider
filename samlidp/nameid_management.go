// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// NameIDManagementProvider is an optional interface of a NameIDProvider, which is required to serve a
// ManageNameIDRequest from a service provider (SAMLCore §3.6, SAMLProfiles §4.5). The NameIDProvider issues
// the identifiers, so it is what keeps the state of them that this protocol changes. Without it those requests
// receive a Responder status with RequestUnsupported, and the metadata lists no ManageNameIDService.
//
// SetSPProvidedID and TerminateNameID are given a request that has been verified to come from the service provider in
// req.ServiceProviderMetadata, which may have been made by the server of the service provider, as on the SOAP
// binding, with no browser cookies. The principal is req.Request.NameID, which was decrypted if the request held
// an EncryptedID. Its SPNameQualifier, when present, names that service provider or an affiliation it is a
// member of, and when omitted means that service provider. Both must return an error that wraps
// ErrUnknownPrincipal unless the identifier is one that the identity provider issued for that service provider
// or affiliation and still uses, and must never create a record for an identifier that it doesn't recognize.
// Any other error sends a Responder status. No error is sent to the service provider.
//
// Neither is called for a request that names nobody, which has req.Unidentified set, such as one with an
// EncryptedID that couldn't be decrypted: these methods change what is stored, so they are only ever given an
// identifier that the service provider sent and may use. Such a request is answered as one for an unknown
// principal is, without asking the provider.
type NameIDManagementProvider interface {
	// SetSPProvidedID records spProvidedID as the alias that the service provider has for the principal. From
	// then on the SPProvidedID of every NameID which carries that identifier to the service provider must be
	// this value (SAMLCore §3.6.3 as changed by errata E55, §8.3.7). In an assertion that is for
	// NameIDProvider.NameID to do. It replaces an earlier alias.
	//
	// The NameID that is recorded with a SessionParticipant doesn't need to be changed: the identity provider
	// asks SPProvidedID for the alias when it matches a LogoutRequest of the service provider with a session,
	// and when it sends the service provider a LogoutRequest, so the sessions that exist follow the change.
	SetSPProvidedID(ctx context.Context, r *http.Request, req *ManageNameIDRequest, spProvidedID string) error

	// SPProvidedID returns the alias that SetSPProvidedID last recorded for the principal that nameID names at
	// the service provider with the entity ID, or "" if there is none, such as after TerminateNameID. nameID is
	// the identifier that the identity provider issued, whatever its SPProvidedID attribute holds. An
	// identifier that isn't recognized is not an error here, or may be reported with ErrUnknownPrincipal:
	// both mean no alias. idp is the identity provider that asks, whose Store has what a provider records.
	//
	// It only reads, and is called while a single logout is handled: for the identifier of a LogoutRequest
	// that the service provider signed and which carries an SPProvidedID that was not recorded when the session
	// was established, and for the identifier of each service provider that a logout is propagated to. r is
	// then the request of that logout, which may come from another service provider or from the browser, or for
	// BackChannelLogout, which has none, one of the identity provider's own making with the context it was given.
	// Another error fails the match with the session, which sends a Responder status, and leaves a propagated
	// LogoutRequest with the identifier that was recorded.
	SPProvidedID(ctx context.Context, r *http.Request, idp *Provider, serviceProviderEntityID string, nameID *saml.NameID) (string, error)

	// TerminateNameID ends the use of the identifier between the identity provider and the service provider:
	// the service provider no longer accepts assertions with it (SAMLCore §3.6.3). State that is kept for the
	// identifier, such as the identifier itself, its SPProvidedID and the consent to it, should be deleted or
	// marked obsolete, and a later request of the service provider about the principal handled as if there
	// had been none (errata E12). The sessions of the principal should not be ended (errata E8), and they are
	// not changed by the identity provider: the service provider can still end one with a LogoutRequest that
	// carries the identifier it was established with, and a logout is still propagated to it with that
	// identifier. SPProvidedID must return "" from then on, as the alias went with the identifier.
	TerminateNameID(ctx context.Context, r *http.Request, req *ManageNameIDRequest) error
}

// spProvidedID returns the alias that the service provider with the entity ID most recently registered for the
// principal that nameID names, with a ManageNameIDRequest, or "" if it registered none or the NameIDProvider is
// not a NameIDManagementProvider. SAMLCore §8.3.7 requires the SPProvidedID of an identifier to be that alias, and
// §3.6.3, as changed by errata E55, requires the identity provider to use it when it communicates with the service
// provider using the identifier, so it is looked up whenever an identifier is compared or sent, rather than copied
// to every record of the identifier.
func (idp *Provider) spProvidedID(r *http.Request, serviceProviderEntityID string, nameID *saml.NameID) (string, error) {
	provider, ok := idp.nameIDProvider(samlcore.RequestContext(r)).(NameIDManagementProvider)
	if !ok {
		return "", nil
	}

	issued := *nameID
	issued.SPProvidedID = ""

	alias, err := provider.SPProvidedID(samlcore.RequestContext(r), r, idp, serviceProviderEntityID, &issued)
	if errors.Is(err, saml.ErrUnknownPrincipal) {
		return "", nil
	}

	return alias, err
}

// ManageNameIDRequest is used by Provider to handle a single ManageNameIDRequest from a service provider.
type ManageNameIDRequest struct {
	IDP           *Provider
	HTTPRequest   *http.Request
	RelayState    string
	RequestBuffer []byte

	// Request is the request. After Validate its NameID is the identifier of the principal, decrypted if the
	// request held an EncryptedID, and its NewID is the new identifier, decrypted if it held a NewEncryptedID.
	Request saml.ManageNameIDRequest

	// serviceProviderMetadata is the metadata of the requester, which Validate establishes and nothing else sets.
	serviceProviderMetadata *saml.EntityDescriptor

	// responseEndpoint is the ManageNameIDService of the service provider which the response is sent to on
	// the front channel. It is nil on the SOAP binding, where the response goes back on the connection of
	// the request. Validate chooses it from the metadata, and nothing else sets it.
	responseEndpoint *saml.Endpoint

	Now time.Time

	// RedirectQuery is the raw query string of a request on the HTTP-Redirect binding which is signed in the
	// query.
	RedirectQuery string

	// SimpleSignature is the signature of a request on the HTTP-POST-SimpleSign binding, or nil.
	SimpleSignature *saml.SimpleSignature

	// NameIDEncrypted is whether the request identified the principal with an EncryptedID.
	NameIDEncrypted bool

	// NewIDEncrypted is whether the request held its new identifier in a NewEncryptedID.
	NewIDEncrypted bool

	// Unidentified is whether the identifier of the request can't be one that the identity provider shares
	// with the service provider: an EncryptedID that couldn't be decrypted, or an identifier of another
	// service provider, of another identity provider, or of the transient format, which errata E12 has this
	// protocol never used with. Request.NameID is then a random identifier that was never issued, and the
	// request is answered as one for an unknown principal is, without the NameIDManagementProvider being
	// asked.
	Unidentified bool

	// binding is the binding that the request was received on.
	binding string

	// verifiedEl is the element of the request that its signature covers, which the encrypted elements are
	// taken from.
	verifiedEl *etree.Element

	// signing holds the keys that the answer is signed with. See signingExchange.
	signing *signingExchange
}

// ServiceProviderMetadata returns the metadata of the service provider that the request is from, which is nil until
// Validate has found it. It is what the storage returned and not a copy, so it must not be changed.
func (req *ManageNameIDRequest) ServiceProviderMetadata() *saml.EntityDescriptor {
	return req.serviceProviderMetadata
}

// ResponseEndpoint returns the ManageNameIDService of the service provider that the response is sent to on the front
// channel, which is nil until Validate has chosen it, and on the SOAP binding, where the response goes back on the
// connection of the request. It is a copy, so changing it doesn't change where the response is sent.
func (req *ManageNameIDRequest) ResponseEndpoint() *saml.Endpoint {
	if req.responseEndpoint == nil {
		return nil
	}

	return new(*req.responseEndpoint)
}

// NewManageNameIDRequest returns a new ManageNameIDRequest for the given HTTP request to the name identifier management
// service, on the HTTP-Redirect, HTTP-POST or HTTP-POST-SimpleSign binding.
//
// The error is ErrMalformedRequest, and such a request is never answered with a SAML response.
func NewManageNameIDRequest(idp *Provider, r *http.Request) (*ManageNameIDRequest, error) {
	req := &ManageNameIDRequest{IDP: idp, HTTPRequest: r, Now: idp.now(samlcore.RequestContext(r))}

	signature, binding, err := readFrontChannelRequest(r)
	if err != nil {
		return nil, saml.ErrMalformedRequest.WithDebugf("failed to parse name identifier management request: %s", err).WithWrap(err)
	}

	req.RequestBuffer, req.RelayState, req.binding = signature.Message, signature.RelayState, binding
	req.RedirectQuery, req.SimpleSignature = signature.RedirectQuery, signature.Simple

	idp.traceReceived(r, binding, req.RequestBuffer)

	return req, nil
}

// Respondable reports whether a failure of the request may be answered with a ManageNameIDResponse that says what
// failed: on the front channel once ResponseEndpoint is set, and on the SOAP binding once the requester is
// authenticated, as LogoutRequest.Respondable describes.
//
// ASVS v5.0.0-16.5.1: a sender that is not verified is not told why the request failed.
func (req *ManageNameIDRequest) Respondable() bool {
	if req.binding == saml.SOAPBinding {
		return req.verifiedEl != nil
	}

	return req.responseEndpoint != nil
}

// state returns what is established of the request.
func (req *ManageNameIDRequest) state() samlcore.RequestState {
	state := samlcore.RequestState{Respondable: req.Respondable(), Verified: req.verifiedEl != nil}

	if samlcore.IsValidAuthnRequestID(req.Request.ID) {
		state.RequestID = req.Request.ID
	}

	switch {
	case req.serviceProviderMetadata != nil:
		state.ServiceProvider = req.serviceProviderMetadata.EntityID
	case req.Request.Issuer != nil:
		state.ServiceProvider = req.Request.Issuer.Value
	}

	state.SigningKeyID = req.signing.signedWith()

	return state
}

func (req *ManageNameIDRequest) header() *saml.RequestAbstractType {
	return &req.Request.RequestAbstractType
}

// Validate checks that the request is valid and signed by its service provider, and assigns the Request,
// ServiceProviderMetadata and ResponseEndpoint properties. The signature is required on every binding:
// SAMLProfiles §4.5.3.1 requires it on HTTP-Redirect and HTTP-POST, and on SOAP it is the only way that the
// requester can authenticate itself (§4.5.4.1).
//
// The error is a StatusError. On the front channel the error of a request that is not Respondable means that the
// request must not be answered with a SAML response at all, because it failed before the requester was verified
// and the endpoint to answer it at was established from metadata. On the SOAP binding, where the answer goes back
// to the caller, such an error is answered with its status codes, which are Requester and RequestDenied.
//
// The EncryptedID and NewEncryptedID are decrypted once the signature is verified. A NewEncryptedID that can't
// be decrypted is an error; an EncryptedID that can't be marks the request Unidentified.
//
// The last check consumes the ID of the request in the ReplayStore of the identity provider (SAMLSec §6.1.2), as
// LogoutRequest.Validate does, so Validate returns nil once for a request: a request that is presented again, such as
// an older one whose NewID would undo a later change, gets an error that wraps ErrReplayed and carries a Requester
// status with RequestDenied, and a failure of the store one with a Responder status. Nothing is recorded for a request
// that fails any other check.
func (req *ManageNameIDRequest) Validate() error {
	// This code runs before any authentication, and the cost of the XML parsing below is proportional to the
	// size of the request.
	//
	// ASVS v5.0.0-15.2.2: what is parsed before the sender is authenticated is limited in size, so that it can't
	// exhaust the server.
	if err := samlcore.CheckAuthnRequestSize(req.RequestBuffer); err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	// ASVS v5.0.0-1.5.1, v5.0.0-1.5.3: a DTD, which entities would be declared in, is refused, and so is XML that the
	// parsers used below would not read alike.
	if err := xmlrv.Validate(req.RequestBuffer); err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	// ASVS v5.0.0-9.2.2: a message of another type than the service is for is refused.
	root, err := parseRequestRoot(req.RequestBuffer, "ManageNameIDRequest")
	if err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	// ASVS v5.0.0-1.5.2: untrusted XML is only deserialized into a fixed type, which it can't choose.
	//nolint:gosec // G709: the size is limited and the XML validated above, as for a LogoutRequest, into a fixed type.
	if err = xml.Unmarshal(req.RequestBuffer, &req.Request); err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	if err = checkRequestTrust(req.header()); err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	// ASVS v5.0.0-9.1.1: the requester is authenticated before the content of the request is acted on.
	endpoint, err := req.verifyRequester(root)
	if err != nil {
		return statusErrorOr(err, saml.ErrInvalidSignature)
	}

	if err = checkRequestHeaderStage(req.header(), req.IDP.clockSkew(samlcore.RequestContext(req.HTTPRequest)), req.IDP.maxIssueDelay(samlcore.RequestContext(req.HTTPRequest)), req.Now, endpoint); err != nil {
		return err
	}

	if err = req.readNewID(); err != nil {
		return err
	}

	subject, err := req.IDP.identifySubject(req.HTTPRequest, req.verifiedEl, req.Request.NameID, req.serviceProviderMetadata, false)
	if err != nil {
		return err
	}

	req.Request.NameID, req.NameIDEncrypted, req.Unidentified = subject.NameID, subject.Encrypted, subject.Unidentified

	// ASVS v5.0.0-6.8.3: a request is only accepted once while it is valid, as its ID is consumed.
	return checkRequestHeaderReplay(req.header(), req.IDP, req.HTTPRequest, replayKindManageNameIDRequest)
}

// verifyRequester verifies the signature of the request, whose root element is given, against the service
// provider of its Issuer, or on the SOAP binding authenticates the transport of a request with none, and assigns
// ServiceProviderMetadata, Request from the content that is authenticated, and on the front channel
// ResponseEndpoint. It returns the URL of the endpoint of the identity provider
// that the request was received at.
func (req *ManageNameIDRequest) verifyRequester(root *etree.Element) (string, error) {
	var err error

	if req.binding == saml.SOAPBinding {
		if req.serviceProviderMetadata, req.verifiedEl, err = req.IDP.verifySOAPRequester(req.HTTPRequest, root, req.Request.Issuer.Value); err != nil {
			return "", err
		}

		return samlcore.UrlString(req.IDP.Config.GetSOAPManageNameIDURL(samlcore.RequestContext(req.HTTPRequest))), req.useVerifiedRequest()
	}

	detached := samlcore.DetachedSignature{RedirectQuery: req.RedirectQuery, Simple: req.SimpleSignature, Message: req.RequestBuffer, RelayState: req.RelayState}

	if req.serviceProviderMetadata, req.verifiedEl, err = req.IDP.verifyFrontChannelRequester(req.HTTPRequest, root, detached, req.Request.Issuer.Value); err != nil {
		return "", err
	}

	if err = req.useVerifiedRequest(); err != nil {
		return "", err
	}

	// SAMLBind §3.4.5.2 and §3.5.5.2 require this of a signed message. The value is checked by the caller.
	if req.Request.Destination == "" {
		return "", errors.New("signed request has no destination")
	}

	if req.responseEndpoint, err = req.IDP.manageNameIDResponseEndpoint(samlcore.RequestContext(req.HTTPRequest), req.serviceProviderMetadata, req.binding); err != nil {
		return "", saml.ErrNoResponseEndpoint.WithDebugError(err)
	}

	return samlcore.UrlString(req.IDP.Config.GetManageNameIDURL(samlcore.RequestContext(req.HTTPRequest))), nil
}

// useVerifiedRequest replaces Request with the content that the signature covers, and repeats the trust checks that
// were made on the original, as AuthnRequest.useVerifiedRequest does.
func (req *ManageNameIDRequest) useVerifiedRequest() error {
	serviceProviderID := req.Request.Issuer.Value

	// ASVS v5.0.0-9.1.1: only the content that the signature covers is used, so what was read before it was verified is
	// replaced.
	req.Request = saml.ManageNameIDRequest{}
	if err := samlcore.UnmarshalElement(req.verifiedEl, &req.Request); err != nil {
		return err
	}

	if err := checkRequestTrust(req.header()); err != nil {
		return err
	}

	if req.Request.Issuer.Value != serviceProviderID {
		return errors.New("signed request has a different issuer")
	}

	return nil
}

// readNewID checks that the verified request has exactly one of a NewID, a NewEncryptedID and a Terminate
// (SAMLCore §3.6.1), and assigns Request.NewID from a NewEncryptedID. Every error is Requester with
// RequestDenied.
//
// A NewEncryptedID must be encrypted with a block cipher in GCM mode. The answer to this request can't hide
// whether the NewEncryptedID was decrypted, as the answer to an undecryptable EncryptedID does, because a
// request that succeeds says that it was. With a cipher in CBC mode, which doesn't protect its own integrity,
// that would let a service provider use the identity provider to decrypt a ciphertext that it didn't make,
// by sending altered copies of it (errata E93). With GCM an altered ciphertext always fails, as does one
// that holds anything but a NewID, and every failure is answered alike.
func (req *ManageNameIDRequest) readNewID() error {
	denied := func(err error) error {
		return saml.ErrRequestDenied.WithDebugError(err)
	}

	var count [3]int

	for i, tag := range []string{"NewID", "NewEncryptedID", "Terminate"} {
		els, err := xmlutil.FindChildren(req.verifiedEl, xmlutil.SAMLProtocolNS, tag)
		if err != nil {
			return denied(err)
		}

		count[i] = len(els)
	}

	// ASVS v5.0.0-2.2.3: a request must ask for one change only, so that two can't contradict each other.
	if count[0]+count[1]+count[2] != 1 {
		return denied(errors.New("request does not have exactly one of a NewID, a NewEncryptedID and a Terminate"))
	}

	if count[2] == 1 {
		req.Request.NewID = ""

		return nil
	}

	if count[1] == 1 {
		req.NewIDEncrypted = true

		newID, err := req.decryptNewID()
		if err != nil {
			return denied(fmt.Errorf("cannot use the NewEncryptedID: %w", err))
		}

		req.Request.NewID = newID
	}

	// ASVS v5.0.0-2.2.1: the identifier that a service provider registers is limited in length.
	if req.Request.NewID == "" || utf8.RuneCountInString(req.Request.NewID) > maxSPProvidedIDLength {
		return denied(fmt.Errorf("the NewID is empty or longer than %d characters", maxSPProvidedIDLength))
	}

	return nil
}

// decryptNewID returns the content of the NewID that the NewEncryptedID of the verified request holds
// (SAMLCore §3.6.1).
func (req *ManageNameIDRequest) decryptNewID() (string, error) {
	encryptedEl, err := xmlutil.FindOneChild(req.verifiedEl, xmlutil.SAMLProtocolNS, "NewEncryptedID")
	if err != nil {
		return "", err
	}

	// ASVS v5.0.0-11.3.3, v5.0.0-11.2.5: only authenticated encryption is accepted here, as the answer tells whether
	// the identifier was decrypted, which would be a padding oracle with CBC.
	if !samlcore.IsAuthenticatedEncryption(encryptedEl) {
		return "", errors.New("it is not encrypted with a block cipher in GCM mode")
	}

	decrypter, err := req.IDP.elementDecrypter(samlcore.RequestContext(req.HTTPRequest))
	if err != nil {
		return "", err
	}

	el, err := decrypter.Decrypt(encryptedEl)
	if err != nil {
		return "", err
	}

	if el.Tag != "NewID" || el.NamespaceURI() != xmlutil.SAMLProtocolNS || len(el.ChildElements()) != 0 {
		return "", errors.New("it does not hold a NewID")
	}

	// Text stops at a processing instruction, so the text after one would be left out of the identifier.
	for _, child := range el.Child {
		switch child.(type) {
		case *etree.CharData, *etree.Comment:
		default:
			return "", errors.New("it holds a NewID with content that is not text")
		}
	}

	return el.Text(), nil
}

// MakeResponse returns the unsigned ManageNameIDResponse to the request with the given status. It has no
// Destination when there is no ResponseEndpoint, as on the SOAP binding, and no InResponseTo when the ID of
// the request is not valid.
func (req *ManageNameIDRequest) MakeResponse(status saml.Status) *saml.ManageNameIDResponse {
	response := &saml.ManageNameIDResponse{
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: req.Now},
		// SAMLProfiles §4.5.4.2: the Issuer MUST be the responding entity.
		Issuer: &saml.Issuer{Format: string(saml.EntityNameIDFormat), Value: req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest))},
		Status: status,
	}

	if samlcore.IsValidAuthnRequestID(req.Request.ID) {
		response.InResponseTo = req.Request.ID
	}

	if req.responseEndpoint != nil {
		response.Destination = samlcore.EndpointResponseLocation(*req.responseEndpoint)
	}

	return response
}

// WriteResponse writes a signed ManageNameIDResponse with the given status: to the ResponseEndpoint, which
// Validate assigns, through the browser, or on the SOAP binding to w in a SOAP envelope. The response is always
// signed, which is how the identity provider authenticates itself (SAMLProfiles §4.5.3.2).
// On the front channel an error wraps ErrResponseNotBuilt if nothing was written.
func (req *ManageNameIDRequest) WriteResponse(w http.ResponseWriter, status saml.Status) error {
	response := req.MakeResponse(status)

	if req.binding == saml.SOAPBinding {
		return req.IDP.writeSOAPMessage(w, req.HTTPRequest, req.serviceProviderMetadata, exchangeOf(&req.signing), response)
	}

	if req.responseEndpoint == nil {
		return fmt.Errorf("%w: the request has no response endpoint", saml.ErrResponseNotBuilt)
	}

	return req.IDP.writeFrontChannelResponse(w, req.HTTPRequest, req.serviceProviderMetadata, exchangeOf(&req.signing), req.responseEndpoint.Binding, response.Destination, req.RelayState, response)
}

// ServeManageNameID handles a SAML ManageNameIDRequest from a service provider on the HTTP-Redirect or HTTP-POST
// binding, at ManageNameIDURL, and answers through the browser with a signed ManageNameIDResponse at a
// ManageNameIDService of its metadata (SAMLProfiles §4.5). The request must be signed. What it asks is done by the
// NameIDProvider, which must implement NameIDManagementProvider: to record its NewID or NewEncryptedID as the
// SPProvidedID of the principal, or with Terminate to end the use of the identifier. The sessions of the principal are
// not ended (errata E8). Once an SPProvidedID is recorded, a LogoutRequest of the service provider that carries it
// finds the sessions that were established before, and a LogoutRequest to the service provider carries it, as
// LogoutRequest.MatchesSession and NameIDManagementProvider describe.
//
// A request that is invalid, can't be verified, or comes from a service provider with no ManageNameIDService
// for a supported binding gets a StatusBadRequest response. A verified request from a service provider with
// such an endpoint is answered there, and the request is reported to the Observer as one EventNameIDManagement:
//
//   - Requester with RequestDenied if it is expired, for another destination, or doesn't have exactly one
//     identifier and one of NewID, NewEncryptedID and Terminate, or its NewEncryptedID can't be used;
//   - VersionMismatch if it is of another version;
//   - Responder with RequestUnsupported if the NameIDProvider is not a NameIDManagementProvider;
//   - Requester with UnknownPrincipal if the provider doesn't recognize the identifier, or, without the
//     provider being asked, if it is one of the transient format (errata E12) or of another service provider,
//     or an EncryptedID that can't be decrypted, which must not be told apart from an unknown principal;
//   - Responder if the provider fails; and otherwise Success.
//
// The identity provider doesn't send a ManageNameIDRequest on the front channel, so a ManageNameIDResponse
// here is refused like any other invalid request.
func (idp *Provider) ServeManageNameID(w http.ResponseWriter, r *http.Request) {
	idp.serve(w, r, saml.EventNameIDManagement, idp.serveManageNameID)
}

func (idp *Provider) serveManageNameID(w http.ResponseWriter, r *http.Request) {
	req, err := NewManageNameIDRequest(idp, r)
	if err != nil {
		idp.observe(r, samlcore.RequestState{}.Event(saml.EventNameIDManagement, err))
		idp.writeHTTPError(w, r, err)

		return
	}

	if err = req.Validate(); err == nil {
		err = idp.manageNameID(r, req)
	}

	req.answer(w, err)
}

// answer completes the HTTP request for a request that was done, if err is nil, or that failed with err, and
// reports it as the event of the operation. On the front channel a request that is not Respondable gets an HTTP
// error, and any other a ManageNameIDResponse with success or with the status of the error.
func (req *ManageNameIDRequest) answer(w http.ResponseWriter, err error) {
	// ASVS v5.0.0-16.3.3: each request is reported to the Observer with its outcome and who asked.
	idp, state := req.IDP, req.state()

	if err != nil && req.binding != saml.SOAPBinding && !state.Respondable {
		idp.observe(req.HTTPRequest, state.Event(saml.EventNameIDManagement, err))
		idp.writeHTTPError(w, req.HTTPRequest, err)

		return
	}

	status := saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}
	if err != nil {
		status = idp.status(req.HTTPRequest, err, state)
	}

	if writeErr := req.WriteResponse(w, status); writeErr != nil {
		err = saml.ErrServerError.WithDebugf("failed to write name identifier management response: %s", writeErr).WithWrap(writeErr)

		switch {
		case req.binding == saml.SOAPBinding:
			samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Server", String: samlcore.SoapFaultStringProcessing})
		case errors.Is(writeErr, saml.ErrResponseNotBuilt):
			idp.writeHTTPError(w, req.HTTPRequest, err)
		}
	}

	state.SigningKeyID = req.signing.signedWith()

	idp.observe(req.HTTPRequest, state.Event(saml.EventNameIDManagement, err))
}

// ServeSOAPManageNameID handles a SAML ManageNameIDRequest from a service provider on the SOAP binding, at
// SOAPManageNameIDURL, and answers on the same connection with a signed ManageNameIDResponse in a SOAP envelope
// (SAMLProfiles §4.5, SAMLBind §3.2). The request must carry an enveloped signature by its issuer, which is how
// the requester authenticates itself (SAMLProfiles §4.5.4.1), unless it has none and the SOAPRequesterAuthenticator
// authenticates its issuer by the binding, which §4.5.4.1 also allows. It is otherwise handled as
// ServeManageNameID describes.
//
// Every SAML message gets a ManageNameIDResponse: one that is not a ManageNameIDRequest gets Requester with
// RequestUnsupported, and one that can't be verified Requester with RequestDenied. A request that is not a POST
// gets StatusMethodNotAllowed, one that is not a SOAP 1.1 envelope gets a Client fault, and a failure to sign or
// write the response gets a Server fault, which is the rule of SAMLBind §3.2.3.3.
func (idp *Provider) ServeSOAPManageNameID(w http.ResponseWriter, r *http.Request) {
	idp.serve(w, r, saml.EventNameIDManagement, idp.serveSOAPManageNameID)
}

func (idp *Provider) serveSOAPManageNameID(w http.ResponseWriter, r *http.Request) {
	soap, ok := idp.receiveSOAPRequest(w, r, saml.EventNameIDManagement)
	if !ok {
		return
	}

	req := &ManageNameIDRequest{IDP: idp, HTTPRequest: r, RequestBuffer: soap.Body, Now: idp.now(samlcore.RequestContext(r)), binding: saml.SOAPBinding}

	var err error

	// ASVS v5.0.0-9.2.2: a message of another type than the service is for is refused.
	if soap.Message.Tag != "ManageNameIDRequest" || soap.Message.NamespaceURI() != xmlutil.SAMLProtocolNS {
		// MakeResponse answers it only if the ID is valid.
		req.Request.ID = soap.Message.SelectAttrValue("ID", "")
		err = saml.ErrRequestUnsupported.WithDebug("failed to handle SOAP name identifier management request: the message is not a ManageNameIDRequest")
	} else if err = req.Validate(); err == nil {
		err = idp.manageNameID(r, req)
	}

	req.answer(w, err)
}

// manageNameID has the NameIDProvider do what the verified req asks, and returns nil if it was done, or the error
// whose status the ManageNameIDResponse has.
func (idp *Provider) manageNameID(r *http.Request, req *ManageNameIDRequest) error {
	provider, ok := idp.nameIDProvider(samlcore.RequestContext(r)).(NameIDManagementProvider)
	if !ok {
		return saml.ErrNotImplemented.WithDebug("cannot manage name identifier: the name identifier provider does not implement NameIDManagementProvider")
	}

	// A request that names nobody is refused without asking the provider, whose methods change what is stored
	// and must never be given the stand-in for an identifier that couldn't be decrypted or isn't one of the
	// requester's. SAMLCore §3.6.3: an identifier that isn't recognized MUST be answered with an error status,
	// and this is the status of every such identifier, so the answer doesn't tell them apart (errata E93).
	//
	// ASVS v5.0.0-11.2.5, v5.0.0-8.2.2: an identifier that could not be decrypted, or is not one of the requester,
	// changes nothing and is answered like one that is not known.
	if req.Unidentified {
		return saml.ErrUnknownPrincipal.WithDebug("the principal of the request is not identified")
	}

	var err error

	if req.Request.Terminate {
		err = provider.TerminateNameID(samlcore.RequestContext(r), r, req)
	} else {
		err = provider.SetSPProvidedID(samlcore.RequestContext(r), r, req, req.Request.NewID)
	}

	switch {
	case err == nil:
		return nil
	case errors.Is(err, saml.ErrUnknownPrincipal):
		// SAMLCore §3.6.3: an identifier that isn't recognized MUST be answered with an error status. Whatever
		// else the error of the provider says is not sent, so that every such identifier is answered alike.
		return saml.ErrUnknownPrincipal.WithDebugError(err)
	default:
		// The error of a provider is a failure of the identity provider, whatever status it carries.
		return saml.ErrServerError.WithDebugf("cannot manage name identifier: %s", err).WithWrap(err)
	}
}
