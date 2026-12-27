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
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// QuerySessionProvider is set in Store.QuerySessionProvider, and is required to serve an AttributeQuery or an
// AuthnQuery. Without it those requests receive a Responder status with RequestUnsupported, and their services are not
// listed in the metadata.
//
// It finds the principal that a query from a service provider names. The request comes from the server of the
// service provider, not the browser of the principal, so it carries no session cookie, and has been verified
// to come from the service provider in req.ServiceProviderMetadata. The NameID is whatever that service
// provider sent: an implementation must only answer for a NameID that the identity provider asserted to that
// service provider, or to an affiliation it belongs to, and so must check the SPNameQualifier where the format
// has one, and decide for itself whether a NameID without one, such as an email address, may be queried by
// this service provider. A transient NameID can only be found by an application whose NameIDProvider, or
// SessionParticipantProvider, stores the ones it issues.
type QuerySessionProvider interface {
	// GetQuerySubject returns a Session describing the principal that nameID identifies for the service
	// provider of req, for an AttributeQuery, or nil if there is none, which sends a Success status with no
	// assertion (SAMLCore §3.3.4), as GetAuthnSessions does. Only the fields of the Session that hold the
	// attributes of the user are used, and the principal doesn't need to be logged in. nameID is copied to the
	// assertion unchanged.
	//
	// An error sends a Responder status, and is not sent to the service provider.
	GetQuerySubject(ctx context.Context, r *http.Request, req *QueryRequest, nameID *saml.NameID) (*saml.Session, error)

	// GetAuthnSessions returns the active sessions of the principal that nameID identifies for the service
	// provider of req, for an AuthnQuery, each of which is stated with its CreateTime, Index,
	// AuthnContextClassRef, AuthnContextDeclRef and AuthenticatingAuthorities. It should return only the
	// sessions in which the service provider was sent an assertion, as the others are no business of it.
	// It returns an empty slice and no error when there is no such principal or session, which sends a
	// Success status with no assertion (SAMLCore §3.3.4).
	//
	// An error sends a Responder status, and is not sent to the service provider.
	GetAuthnSessions(ctx context.Context, r *http.Request, req *QueryRequest, nameID *saml.NameID) ([]*saml.Session, error)
}

// AssertionStore keeps the assertions that the identity provider issues, so that a service provider can fetch one by
// its ID with an AssertionIDRequest (SAMLCore §3.3.1) or on the SAML URI binding (SAMLBind §3.7). It is the
// Store.AssertionStore field.
type AssertionStore interface {
	// SaveAssertion is called with each assertion as issued: by single sign-on, and for the answer to an
	// AttributeQuery or AuthnQuery. assertion belongs to the store, which must keep every field of it. The
	// assertion is a bearer token until its NotOnOrAfter, and holds the attributes of the principal, so it must
	// be stored as carefully as a session.
	//
	// An error is reported to the Observer and doesn't fail the request that issued the assertion.
	SaveAssertion(ctx context.Context, assertion *StoredAssertion) error

	// GetAssertion returns the saved assertion with that ID, as it was saved, or an error that wraps
	// [os.ErrNotExist] if it is unknown or has expired. The assertion is only returned to the service provider it was
	// issued to, and is not modified. The ctx is that of a request from the server of the service provider.
	//
	// Another error sends a Responder status, and is not sent to the service provider.
	GetAssertion(ctx context.Context, id string) (*StoredAssertion, error)
}

// StoredAssertion is an assertion that an AssertionStore keeps.
type StoredAssertion struct {
	// Assertion is the assertion as it was signed, if it was, and before it was encrypted as a whole, with any
	// EncryptedID and EncryptedAttribute in place of their plaintext.
	Assertion *etree.Element

	// samlsp.Provider is the entity ID of the service provider the assertion was issued to, which is the only one it is
	// returned to.
	ServiceProvider string

	// NotOnOrAfter is the end of the validity of the assertion, after which there is no use in keeping it, or
	// the zero time if it has no Conditions.
	NotOnOrAfter time.Time

	// Encrypted is whether the assertion was sent to the service provider as an EncryptedAssertion. Such an
	// assertion is only ever returned encrypted again, whatever the IssuancePolicy now gives, so it is not
	// returned at all on the URI binding, which can't carry an EncryptedAssertion.
	Encrypted bool
}

// QueryRequest is used by Provider to handle a single request of the assertion query and request protocol from a
// service provider (SAMLCore §3.3): an AttributeQuery, an AuthnQuery or an AssertionIDRequest. Exactly one of those
// fields is set, according to the service that received it.
type QueryRequest struct {
	IDP           *Provider
	HTTPRequest   *http.Request
	RequestBuffer []byte

	// serviceProviderMetadata is the metadata of the service provider that signed the request.
	serviceProviderMetadata *saml.EntityDescriptor

	AttributeQuery     *saml.AttributeQuery
	AuthnQuery         *saml.AuthnQuery
	AssertionIDRequest *saml.AssertionIDRequest

	Now time.Time

	// message is the local name of the request that the service accepts, and endpoint is the URL of the
	// service, which a Destination must be.
	message, endpoint string

	// id is the ID of the request, which the response is in answer to.
	id string

	// verified is the element that the signature of the service provider covers.
	verified *etree.Element

	// signing holds the keys that the answer is signed with. See signingExchange.
	signing *signingExchange

	// issued is the assertion that issueAssertion made, which the MessageObserver is shown in plaintext.
	issued *saml.Assertion
}

// ServiceProviderMetadata returns the metadata of the service provider that signed the request, which is nil until
// the request is validated. It is what the storage returned and not a copy, so it must not be changed.
func (req *QueryRequest) ServiceProviderMetadata() *saml.EntityDescriptor {
	return req.serviceProviderMetadata
}

// ServeAttributeQuery handles a SAML AttributeQuery from a service provider on the SOAP binding, at
// AttributeServiceURL, and answers on the same connection with a signed Response in a SOAP envelope (SAMLProfiles
// §6, SAMLCore §3.3.2.3). The identity provider must have a QuerySessionProvider, which finds the
// principal that the Subject of the query names.
//
// The attributes are those that single sign-on can state about the principal, released by the
// AttributeReleasePolicy, and then narrowed to the ones the query names. DefaultAttributeReleasePolicy releases no
// more than it does for single sign-on to the default AttributeConsumingService of the metadata of the service
// provider, so a query is not answered with anything that single sign-on would withhold. A query that
// names no attributes asks for all of them. The answer is one assertion with one AttributeStatement, whose Subject
// is the identifier of the query with no SubjectConfirmation, signed, and encrypted as for single sign-on: if the
// service provider has an encryption key, unless the IssuancePolicy gives NoAssertionEncryption for it. If nothing
// is released the answer is Success with no assertion (SAMLCore §3.3.4).
//
// The Subject of the query may name the principal with an EncryptedID, which is decrypted with the encryption key
// of the identity provider, and the assertion then carries the identifier as an EncryptedID to the service
// provider. A service provider with no encryption key gets Requester/RequestUnsupported for one. An EncryptedID
// that can't be decrypted, or that holds an identifier the identity provider doesn't share with the service
// provider, is answered as a principal that is not found, and the reason is only reported to the Observer as
// EventPrincipalUnidentified.
//
// The request must carry an enveloped signature by its issuer, or have none and be authenticated by the
// SOAPRequesterAuthenticator, such as with a TLS client certificate (SAMLProfiles §6.4.1). Every SAML message gets a
// Response: one that is not an AttributeQuery gets Requester/RequestUnsupported, one that can't be verified gets
// Requester/RequestDenied, and one that is verified but expired, for another destination or of another version gets the
// matching error status. A Subject that is a BaseID, or that has a SubjectConfirmation, gets
// Requester/RequestUnsupported; one with more than one identifier, or a NameID whose SPNameQualifier is not the service
// provider or an affiliation it is a member of, gets Requester/RequestDenied; and a principal that is not found gets
// Success with no assertion, as when nothing is released, so that the answer doesn't tell which principals exist. A
// request that was already answered gets Requester/RequestDenied (SAMLSec §6.1.2), and a failure of the ReplayStore
// Responder. A request that is not a POST gets StatusMethodNotAllowed, one that is not a SOAP 1.1 envelope gets a
// Client fault, and a failure to sign or write the response gets a Server fault.
func (idp *Provider) ServeAttributeQuery(w http.ResponseWriter, r *http.Request) {
	idp.serveQuery(w, r, samlcore.AttributeQueryMessage, idp.Config.GetAttributeServiceURL)
}

// ServeAuthnQuery handles a SAML AuthnQuery from a service provider on the SOAP binding, at AuthnQueryServiceURL,
// and answers on the same connection with a signed Response in a SOAP envelope (SAMLProfiles §6, SAMLCore
// §3.3.2.2). The identity provider must have a QuerySessionProvider, which finds the sessions of the
// principal that the Subject of the query names. Nobody is authenticated by a query.
//
// The sessions are narrowed to the one with the SessionIndex of the query, if it has one, and to those that the
// AuthnContextEnforcer finds to satisfy its RequestedAuthnContext, if it has one. The answer is one assertion with
// an AuthnStatement for each session that is left, made like that of ServeAttributeQuery, or Success with no
// assertion if none is left (SAMLCore §3.3.4).
//
// Requests are authenticated and refused as ServeAttributeQuery describes.
func (idp *Provider) ServeAuthnQuery(w http.ResponseWriter, r *http.Request) {
	idp.serveQuery(w, r, samlcore.AuthnQueryMessage, idp.Config.GetAuthnQueryServiceURL)
}

// ServeAssertionIDRequest handles a SAML AssertionIDRequest from a service provider on the SOAP binding, at
// AssertionIDRequestServiceURL, and answers on the same connection with a signed Response in a SOAP envelope
// (SAMLProfiles §6, SAMLCore §3.3.1). The identity provider must have an AssertionStore, and otherwise the answer
// is Responder/RequestUnsupported.
//
// An assertion is only returned to the service provider it was issued to, which is stricter than SAMLCore
// requires, so that a service provider can't fetch the assertions of another by their IDs. It is returned as it
// was signed, and encrypted again as for single sign-on: if the service provider has an encryption key, unless the
// IssuancePolicy gives NoAssertionEncryption for it, as it does now and not as it did when the assertion was
// issued. An ID that
// is unknown, expired or of an assertion issued to another service provider is left out, and if none is left the
// answer is Success with no assertion (SAMLCore §3.3.4). A request for more than 32 assertions gets
// Responder/TooManyResponses.
//
// Requests are authenticated and refused as ServeAttributeQuery describes.
func (idp *Provider) ServeAssertionIDRequest(w http.ResponseWriter, r *http.Request) {
	idp.serveQuery(w, r, samlcore.AssertionIDRequestMessage, idp.Config.GetAssertionIDRequestServiceURL)
}

// serveQuery handles a request of the assertion query and request protocol whose local name must be message, at
// the service whose URL endpoint returns.
//
// Each request is reported to the Observer as one event of the kind of its service. A request whose sender is not
// verified gets the status codes of its error and nothing else, as SAMLBind §3.2.3.3 has a SAML processing error
// on the SOAP binding answered with a status, and there is nobody yet to say more to.
func (idp *Provider) serveQuery(w http.ResponseWriter, r *http.Request, message string, endpoint func(ctx context.Context) url.URL) {
	kind := saml.EventAssertionIDRequest

	switch message {
	case samlcore.AttributeQueryMessage:
		kind = saml.EventAttributeQuery
	case samlcore.AuthnQueryMessage:
		kind = saml.EventAuthnQuery
	}

	idp.serve(w, r, kind, func(w http.ResponseWriter, r *http.Request) { idp.answerQuery(w, r, kind, message, endpoint) })
}

// answerQuery does what serveQuery describes, for the kind of the event of the service.
func (idp *Provider) answerQuery(w http.ResponseWriter, r *http.Request, kind saml.EventKind, message string, endpoint func(ctx context.Context) url.URL) {
	soap, ok := idp.receiveSOAPRequest(w, r, kind)
	if !ok {
		return
	}

	req := &QueryRequest{
		IDP:           idp,
		HTTPRequest:   r,
		RequestBuffer: soap.Body,
		Now:           idp.now(samlcore.RequestContext(r)),
		message:       message,
		endpoint:      samlcore.UrlString(endpoint(samlcore.RequestContext(r))),
	}

	var (
		assertions []*etree.Element
		err        error
	)

	// ASVS v5.0.0-9.2.2: a message of another type than the service is for is refused.
	if soap.Message.Tag != message || soap.Message.NamespaceURI() != xmlutil.SAMLProtocolNS {
		// The response answers it only if the ID is valid.
		req.id = soap.Message.SelectAttrValue("ID", "")
		err = saml.ErrRequestUnsupported.WithDebugf("the message is not an %s", message)
	} else {
		assertions, err = req.answer()
	}

	status, state := saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}, req.state()

	if err != nil {
		// An error that is not a StatusError is not the fault of the requester, and its text is never sent.
		//
		// ASVS v5.0.0-16.5.1: a requester that is not verified gets the status codes alone, and no other gets the text
		// of an internal error.
		status = idp.status(r, err, state)
	}

	if writeErr := req.writeResponse(w, status, assertions); writeErr != nil {
		err = saml.ErrServerError.WithDebugf("failed to write SOAP %s response: %s", message, writeErr).WithWrap(writeErr)

		samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Server", String: samlcore.SoapFaultStringProcessing})
	}

	state.SigningKeyID = req.signing.signedWith()

	// ASVS v5.0.0-16.3.3: each query is reported to the Observer with its outcome and who asked.
	idp.observe(r, state.Event(kind, err))
}

// state returns what is established of the request. The requester is established once its signature is verified.
func (req *QueryRequest) state() samlcore.RequestState {
	header := req.header()

	state := samlcore.RequestState{Verified: req.verified != nil, Respondable: req.verified != nil, RequestID: req.id}

	if samlcore.IsValidAuthnRequestID(header.ID) {
		state.RequestID = header.ID
	} else if !samlcore.IsValidAuthnRequestID(state.RequestID) {
		state.RequestID = ""
	}

	switch {
	case req.serviceProviderMetadata != nil:
		state.ServiceProvider = req.serviceProviderMetadata.EntityID
	case header.Issuer != nil:
		state.ServiceProvider = header.Issuer.Value
	}

	state.SigningKeyID = req.signing.signedWith()

	return state
}

// answer validates the request and returns the assertions that answer it, each signed and possibly encrypted,
// which may be none. An error that is not a StatusError means Responder.
func (req *QueryRequest) answer() ([]*etree.Element, error) {
	if err := req.validate(); err != nil {
		// Anything that failed before the request stage is a request that can't be trusted.
		return nil, statusErrorOr(err, saml.ErrMalformedRequest)
	}

	switch req.message {
	case samlcore.AttributeQueryMessage:
		return req.answerAttributeQuery()
	case samlcore.AuthnQueryMessage:
		return req.answerAuthnQuery()
	default:
		return req.answerAssertionIDRequest()
	}
}

// validate checks that the request is valid and authenticated as from its service provider, by its signature or the
// transport, and assigns ServiceProviderMetadata and the request field from the content that is authenticated. An error
// that is not a StatusError is of a request that could not be read, which is ErrMalformedRequest to the caller.
func (req *QueryRequest) validate() error {
	// This code runs before any authentication. The size of the request is limited by soapMaxMessageSize.
	//
	// ASVS v5.0.0-1.5.1, v5.0.0-1.5.3: a DTD, which entities would be declared in, is refused, and so is XML that the
	// parsers used below would not read alike.
	if err := xmlrv.Validate(req.RequestBuffer); err != nil {
		return err
	}

	if err := req.unmarshal(func(v any) error { return xml.Unmarshal(req.RequestBuffer, v) }); err != nil {
		return err
	}

	if err := req.checkTrust(); err != nil {
		return err
	}

	doc := etree.NewDocument()

	if err := doc.ReadFromBytes(req.RequestBuffer); err != nil {
		return err
	}

	if doc.Root() == nil {
		return errors.New("request has no root element")
	}

	serviceProviderID := req.header().Issuer.Value

	// ASVS v5.0.0-9.1.1: the requester is authenticated by its signature, or by the transport if the application allows
	// it, before the content is acted on.
	metadata, verified, err := req.IDP.verifySOAPRequester(req.HTTPRequest, doc.Root(), serviceProviderID)
	if err != nil {
		return err
	}

	// The request is replaced with the content that the signature covers, and the trust checks that were made on the
	// original are repeated, as AuthnRequest.useVerifiedRequest does.
	//
	// ASVS v5.0.0-9.1.1: only the content that the signature covers is used, so what was read before it was verified is
	// replaced.
	if err = req.unmarshal(func(v any) error { return samlcore.UnmarshalElement(verified, v) }); err != nil {
		return err
	}

	if err = req.checkTrust(); err != nil {
		return err
	}

	if req.header().Issuer.Value != serviceProviderID {
		return errors.New("signed request has a different issuer")
	}

	req.serviceProviderMetadata, req.verified = metadata, verified

	if err = req.checkRequestStage(); err != nil {
		return err
	}

	// ASVS v5.0.0-6.8.3: a request is only accepted once while it is valid, as its ID is consumed.
	return req.checkReplay()
}

// checkReplay consumes the ID of the request in the ReplayStore of the identity provider (SAMLSec §6.1.2). It is the
// last check of validate, so the request is verified, and only a registered service provider can add to the store. The
// ID is recorded for the kind of the message until the request would be refused for its age, which is MaxIssueDelay and
// MaxClockSkew after its IssueInstant, and MaxClockSkew longer. The error is a StatusError: Requester with
// RequestDenied for a replay, and Responder if the store failed.
func (req *QueryRequest) checkReplay() error {
	kind := replayKindAssertionIDRequest

	switch req.message {
	case samlcore.AttributeQueryMessage:
		kind = replayKindAttributeQuery
	case samlcore.AuthnQueryMessage:
		kind = replayKindAuthnQuery
	}

	return checkRequestHeaderReplay(req.header(), req.IDP, req.HTTPRequest, kind)
}

// unmarshal replaces the request field of the message of the service with one that decode fills.
//
// ASVS v5.0.0-1.5.2: untrusted XML is only deserialized into the fixed type of the service, which it can't choose.
func (req *QueryRequest) unmarshal(decode func(v any) error) error {
	req.AttributeQuery, req.AuthnQuery, req.AssertionIDRequest, req.id = nil, nil, nil, ""

	var err error

	switch req.message {
	case samlcore.AttributeQueryMessage:
		query := &saml.AttributeQuery{}
		if err = decode(query); err == nil {
			req.AttributeQuery = query
		}
	case samlcore.AuthnQueryMessage:
		query := &saml.AuthnQuery{}
		if err = decode(query); err == nil {
			req.AuthnQuery = query
		}
	default:
		request := &saml.AssertionIDRequest{}
		if err = decode(request); err == nil {
			req.AssertionIDRequest = request
		}
	}

	if err != nil {
		return err
	}

	req.id = req.header().ID

	return nil
}

// header returns the common content of the request.
func (req *QueryRequest) header() *saml.RequestAbstractType {
	switch {
	case req.AttributeQuery != nil:
		return &req.AttributeQuery.RequestAbstractType
	case req.AuthnQuery != nil:
		return &req.AuthnQuery.RequestAbstractType
	case req.AssertionIDRequest != nil:
		return &req.AssertionIDRequest.RequestAbstractType
	default:
		return new(saml.RequestAbstractType)
	}
}

// checkTrust makes the checks on the identity of the request that are needed before the service provider can
// be looked up. SAMLProfiles §6.4.1 requires the Issuer, but not that it is of the entity format.
func (req *QueryRequest) checkTrust() error {
	return checkRequestIdentity(req.header())
}

// checkRequestStage makes the checks on the content of the request that are reported to the service provider
// with a status of their own. It must only run once the requester is verified, on the content that the
// signature covers. The error is a StatusError.
//
// ASVS v5.0.0-9.2.1, v5.0.0-9.2.3: a request is only accepted within the time after its IssueInstant that MaxIssueDelay
// allows, and if a Destination that it has is this service.
func (req *QueryRequest) checkRequestStage() error {
	ctx := samlcore.RequestContext(req.HTTPRequest)

	return checkRequestHeaderStage(req.header(), req.IDP.clockSkew(ctx), req.IDP.maxIssueDelay(ctx), req.Now, req.endpoint)
}

// querySubject is the principal that the Subject of a query names.
type querySubject struct {
	// NameID is a copy of the identifier, decrypted if the query held an EncryptedID, which the assertions in
	// answer to it must carry (SAMLCore §3.3.4). It is nil when the principal is not identified.
	NameID *saml.NameID

	// Encrypted is whether the query held an EncryptedID, so that the assertions in answer to it carry one.
	Encrypted bool
}

// subject returns the principal that the Subject of a query names with a NameID or an EncryptedID. The error is a
// StatusError, or means Responder.
//
// An EncryptedID is only decrypted for a service provider that has an encryption key, as the identifier is sent
// back encrypted, and otherwise the query gets Requester/RequestUnsupported. One that can't be decrypted, or holds
// an identifier that the identity provider doesn't share with the service provider, leaves the principal not
// identified, which is answered like a principal that is not found: a Success with no assertion. The reason is
// only reported to the Observer, as an answer which tells the requester that an EncryptedID was decrypted, or what
// it held, would let it use the identity provider to learn about a ciphertext that it didn't make (errata E93). The
// signature of the query, which covers the EncryptedID, is verified first (SAMLCore §6.2).
func (req *QueryRequest) subject(subject *saml.Subject) (querySubject, error) {
	// SAMLCore §3.3.2.1 requires the Subject.
	if subject == nil {
		return querySubject{}, saml.ErrInvalidRequest.WithDebug("the query has no Subject")
	}

	identifiers := subjectIdentifiers(req.verified)

	// ASVS v5.0.0-2.2.3: a query must identify the principal in one way only, so that two identifiers can't contradict
	// each other.
	if len(identifiers) > 1 {
		return querySubject{}, saml.ErrRequestDenied.WithDebug("the Subject of the query has more than one identifier")
	}

	if len(identifiers) == 1 && identifiers[0].Tag == "BaseID" {
		return querySubject{}, saml.ErrRequestUnsupported.WithDebug("the Subject of the query has a BaseID, which is not supported")
	}

	// SAMLCore §3.3.4 requires the Subject of the assertion to be confirmable in a manner that the query
	// lists, and the assertions made here have no SubjectConfirmation at all.
	if len(subject.SubjectConfirmations) != 0 {
		return querySubject{}, saml.ErrRequestUnsupported.WithDebug("the Subject of the query has a SubjectConfirmation, which is not supported")
	}

	if len(identifiers) == 1 && identifiers[0].Tag == "EncryptedID" {
		return req.encryptedSubject(identifiers[0])
	}

	if subject.NameID == nil || subject.NameID.Value == "" {
		return querySubject{}, saml.ErrUnknownPrincipal.WithDebug("the Subject of the query has no NameID")
	}

	nameID := *subject.NameID

	// A NameID that is qualified with another service provider was not asserted to this one, unless it is an
	// affiliation that this one is a member of (SAMLCore §2.2.2, §8.3.7).
	serviceProviderID := req.serviceProviderMetadata.EntityID

	// ASVS v5.0.0-8.2.2: a service provider may not ask about an identifier that is qualified for another one.
	if nameID.SPNameQualifier != "" && nameID.SPNameQualifier != serviceProviderID {
		err := req.IDP.checkAffiliation(req.HTTPRequest, serviceProviderID, nameID.SPNameQualifier)

		switch {
		case errors.Is(err, saml.ErrInvalidNameIDPolicy):
			return querySubject{}, saml.ErrRequestDenied.WithDebugf("the SPNameQualifier of the NameID is not the service provider or an affiliation it is a member of: %s", err)
		case err != nil:
			return querySubject{}, err
		}
	}

	return querySubject{NameID: &nameID}, nil
}

// encryptedSubject returns the principal that the EncryptedID element of the Subject of a query names, as subject
// describes.
//
// ASVS v5.0.0-11.2.5: an EncryptedID that can't be decrypted is answered like a principal that is not found, which
// leaves the requester no oracle.
func (req *QueryRequest) encryptedSubject(encryptedIDEl *etree.Element) (querySubject, error) {
	if req.authnRequest().spEncryptionKeyDescriptor() == nil {
		return querySubject{}, saml.ErrRequestUnsupported.WithDebug("the Subject of the query has an EncryptedID, and the service provider has no encryption key to send it back to")
	}

	decrypter, err := req.IDP.elementDecrypter(samlcore.RequestContext(req.HTTPRequest))

	var nameID *saml.NameID
	if err == nil {
		nameID, err = decrypter.DecryptNameID(encryptedIDEl)
	}

	if err != nil {
		err = fmt.Errorf("cannot decrypt the EncryptedID: %w", err)
	} else {
		err = req.IDP.checkSubjectNameID(req.HTTPRequest, nameID, req.serviceProviderMetadata, true)
	}

	if err != nil {
		req.IDP.observe(req.HTTPRequest, req.state().Warning(saml.EventPrincipalUnidentified,
			saml.ErrUnknownPrincipal.WithDebugf("the principal of the query is not identified: %s", err).WithWrap(err)))

		return querySubject{Encrypted: true}, nil
	}

	return querySubject{NameID: nameID, Encrypted: true}, nil
}

// subjectIdentifiers returns the NameID, EncryptedID and BaseID elements of the Subject of the request element, a
// query or an AuthnRequest. Subject doesn't hold the EncryptedID or BaseID, so they are looked for in the content
// that was verified.
func subjectIdentifiers(request *etree.Element) []*etree.Element {
	var identifiers []*etree.Element

	for _, child := range request.ChildElements() {
		if child.Tag != "Subject" || child.NamespaceURI() != samlcore.SamlAssertionNS {
			continue
		}

		for _, identifier := range child.ChildElements() {
			if identifier.NamespaceURI() != samlcore.SamlAssertionNS {
				continue
			}

			switch identifier.Tag {
			case "NameID", "EncryptedID", "BaseID":
				identifiers = append(identifiers, identifier)
			}
		}
	}

	return identifiers
}

// answerAttributeQuery returns the assertion that states the attributes an AttributeQuery asks for, or none if
// no attribute is released.
func (req *QueryRequest) answerAttributeQuery() ([]*etree.Element, error) {
	provider := req.IDP.Store.GetQuerySessionProvider(samlcore.RequestContext(req.HTTPRequest))
	if provider == nil {
		return nil, saml.ErrNotImplemented.WithDebug("the identity provider has no QuerySessionProvider")
	}

	query := req.AttributeQuery

	if err := samlcore.CheckQueriedAttributes(query.Attributes); err != nil {
		return nil, err
	}

	subject, err := req.subject(query.Subject)
	if err != nil || subject.NameID == nil {
		return nil, err
	}

	session, err := provider.GetQuerySubject(samlcore.RequestContext(req.HTTPRequest), req.HTTPRequest, req, subject.NameID)
	if err != nil {
		return nil, fmt.Errorf("cannot find the subject of the query: %w", err)
	}

	// SAMLCore §3.3.4: there is nothing to state about a principal that is not known, so the response has no
	// assertion and is a Success, as for an AuthnQuery, and as for one that is not identified. UnknownPrincipal
	// would tell the service provider which principals exist.
	if session == nil {
		return nil, nil
	}

	// A query is never answered with more than single sign-on states without an AttributeConsumingServiceIndex.
	ceiling := defaultAttributeConsumingService(req.spSSODescriptor().AttributeConsumingServices)

	candidates, err := req.IDP.principalAttributes(req.HTTPRequest, req.state(), req.serviceProviderMetadata, ceiling, session)
	if err != nil {
		return nil, fmt.Errorf("cannot collect attributes: %w", err)
	}

	// ASVS v5.0.0-8.2.3, v5.0.0-14.2.6: a service provider is only told the attributes that the AttributeReleasePolicy
	// releases to it, which by default are at most those that its metadata asks for.
	released, err := req.IDP.attributeReleasePolicy(samlcore.RequestContext(req.HTTPRequest)).ReleaseAttributes(samlcore.RequestContext(req.HTTPRequest), AttributeReleaseRequest{
		HTTPRequest:             req.HTTPRequest,
		ServiceProviderMetadata: req.serviceProviderMetadata,
		Ceiling:                 ceiling,
		Requested:               query.Attributes,
		Query:                   req,
	}, session, candidates)
	if err != nil {
		return nil, fmt.Errorf("cannot release attributes: %w", err)
	}

	// The policy decides among every candidate, as it does for single sign-on, so that what it requires or
	// chooses doesn't depend on what the query names. SAMLCore §3.3.2.3: an attribute that is returned MUST NOT
	// contain a value that the query doesn't list, whatever the policy decided.
	released = narrowToQueriedAttributes(query.Attributes, released)

	// SAMLCore §3.3.4: with nothing to state, the response has no assertion and is a Success.
	if len(released) == 0 {
		return nil, nil
	}

	assertion := req.newAssertion(subject.NameID)
	assertion.AttributeStatements = []saml.AttributeStatement{{Attributes: released}}

	return req.issueAssertion(assertion, subject.Encrypted)
}

// narrowToQueriedAttributes returns the parts of attributes that an AttributeQuery listing queried asks for
// (SAMLCore §3.3.2.3): all of them if it lists none, and otherwise those it lists by Name and a compatible
// NameFormat, with only the values it lists for any that it lists values of.
//
// ASVS v5.0.0-15.3.1: only the attributes and values that were asked for are returned.
func narrowToQueriedAttributes(queried, attributes []saml.Attribute) []saml.Attribute {
	if len(queried) == 0 {
		return attributes
	}

	var narrowed []saml.Attribute

	for _, candidate := range attributes {
		if attribute, ok := narrowAttribute(queried, candidate); ok {
			narrowed = append(narrowed, attribute)
		}
	}

	return narrowed
}

// answerAuthnQuery returns the assertion that states the authentications an AuthnQuery asks for, or none if
// there is none to state.
func (req *QueryRequest) answerAuthnQuery() ([]*etree.Element, error) {
	provider := req.IDP.Store.GetQuerySessionProvider(samlcore.RequestContext(req.HTTPRequest))
	if provider == nil {
		return nil, saml.ErrNotImplemented.WithDebug("the identity provider has no QuerySessionProvider")
	}

	query := req.AuthnQuery

	subject, err := req.subject(query.Subject)
	if err != nil || subject.NameID == nil {
		return nil, err
	}

	sessions, err := provider.GetAuthnSessions(samlcore.RequestContext(req.HTTPRequest), req.HTTPRequest, req, subject.NameID)
	if err != nil {
		return nil, fmt.Errorf("cannot find the sessions of the subject of the query: %w", err)
	}

	enforcer := req.IDP.authnContextEnforcer(samlcore.RequestContext(req.HTTPRequest))

	var statements []saml.AuthnStatement

	// The SessionIndex and RequestedAuthnContext of the query are filters (SAMLCore §3.3.2.2). The order of the
	// requested classes means nothing for a query (errata E45 to §3.3.2.2.1), only whether a session satisfies them.
	for _, session := range sessions {
		if session == nil || (query.SessionIndex != "" && session.Index != query.SessionIndex) {
			continue
		}

		if query.RequestedAuthnContext != nil && enforcer.SatisfiesAuthnContext(samlcore.RequestContext(req.HTTPRequest), req.serviceProviderMetadata, query.RequestedAuthnContext, session) != nil {
			continue
		}

		statements = append(statements, saml.AuthnStatement{
			AuthnInstant:    saml.RelaxedTime{Time: session.CreateTime},
			SessionIndex:    session.Index,
			SubjectLocality: sessionSubjectLocality(session),
			AuthnContext:    sessionAuthnContext(session),
		})
	}

	// SAMLCore §3.3.4: with nothing to state, the response has no assertion and is a Success.
	if len(statements) == 0 {
		return nil, nil
	}

	assertion := req.newAssertion(subject.NameID)
	assertion.AuthnStatements = statements

	return req.issueAssertion(assertion, subject.Encrypted)
}

// sessionSubjectLocality returns the SubjectLocality of the ClientAddress of session, or nil if it has none. The
// address of the HTTP request is never used for a query, as it is that of the service provider.
func sessionSubjectLocality(session *saml.Session) *saml.SubjectLocality {
	ip, err := netip.ParseAddr(session.ClientAddress)
	if err != nil {
		return nil
	}

	return &saml.SubjectLocality{Address: ip.WithZone("").String()}
}

// answerAssertionIDRequest returns the assertions that an AssertionIDRequest names and that were issued to its
// service provider, each as it was signed, and encrypted again if the service provider has an encryption key and
// the IssuancePolicy doesn't give NoAssertionEncryption for it.
func (req *QueryRequest) answerAssertionIDRequest() ([]*etree.Element, error) {
	store := req.IDP.Store.GetAssertionStore(samlcore.RequestContext(req.HTTPRequest))
	if store == nil {
		return nil, saml.ErrNotImplemented.WithDebug("the identity provider has no AssertionStore")
	}

	refs := req.AssertionIDRequest.AssertionIDRefs

	switch {
	case len(refs) == 0:
		// SAMLCore §3.3.1 requires at least one.
		return nil, saml.ErrInvalidRequest.WithDebug("the request has no AssertionIDRef")
	// ASVS v5.0.0-15.2.2: the assertions that one request may ask for are limited, as each is looked up and encrypted.
	case len(refs) > maxAssertionIDRefs:
		return nil, saml.ErrTooManyResponses.WithDebugf("the request has more than %d AssertionIDRef elements", maxAssertionIDRefs)
	}

	var (
		assertions []*etree.Element
		seen       []string
	)

	shell := req.authnRequest()

	for _, ref := range refs {
		// The value is an xs:NCName, whose whitespace collapses.
		id := strings.TrimSpace(ref.Value)
		if id == "" || slices.Contains(seen, id) {
			continue
		}

		seen = append(seen, id)

		stored, err := storedAssertion(req.HTTPRequest, store, id)
		if err != nil {
			return nil, fmt.Errorf("cannot get an assertion: %w", err)
		}

		// An assertion issued to another service provider is treated as unknown, which is stricter than the
		// audience rule a requester would apply itself, so that one can't fetch those of another by guessing.
		//
		// ASVS v5.0.0-8.2.2: an assertion is only returned to the service provider that it was issued to, and to any
		// other it is unknown.
		if !stored.isFor(req.serviceProviderMetadata.EntityID, id) {
			continue
		}

		el, err := shell.encryptStoredAssertion(stored)
		if err != nil {
			return nil, fmt.Errorf("cannot encrypt an assertion: %w", err)
		}

		assertions = append(assertions, el)
	}

	return assertions, nil
}

// storedAssertion returns the assertion with the ID from the store, or nil if there is none.
func storedAssertion(r *http.Request, store AssertionStore, id string) (*StoredAssertion, error) {
	stored, err := store.GetAssertion(samlcore.RequestContext(r), id)

	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}

	return stored, nil
}

// isFor reports whether the stored assertion is the SAML assertion with that ID and was issued to the service
// provider with that entity ID, which also guards against a store that returns something else.
func (stored *StoredAssertion) isFor(serviceProviderEntityID, id string) bool {
	if stored == nil || stored.Assertion == nil || stored.ServiceProvider != serviceProviderEntityID {
		return false
	}

	el := stored.Assertion

	return el.Tag == "Assertion" && el.NamespaceURI() == samlcore.SamlAssertionNS && el.SelectAttrValue("ID", "") == id
}

// encryptStoredAssertion returns the stored assertion as it is returned to the service provider of req: encrypted
// as a whole if it was sent encrypted, or if the IssuancePolicy now has it encrypted, and otherwise in plaintext.
func (req *AuthnRequest) encryptStoredAssertion(stored *StoredAssertion) (*etree.Element, error) {
	encrypter, err := req.storedAssertionEncrypter(stored)
	if err != nil {
		return nil, err
	}

	if encrypter == nil {
		return stored.Assertion.Copy(), nil
	}

	return encrypter.EncryptAssertion(stored.Assertion.Copy())
}

// storedAssertionEncrypter returns the encrypter that the stored assertion is encrypted with as a whole when it
// is returned to the service provider of req, or nil if it is returned in plaintext. One that was sent encrypted
// is encrypted again to the current key of the service provider, whatever the IssuancePolicy now gives, and an
// error is returned if there is no such key. Otherwise the IssuancePolicy decides, as for single sign-on.
func (req *AuthnRequest) storedAssertionEncrypter(stored *StoredAssertion) (*samlcore.ElementEncrypter, error) {
	encrypter, err := req.wholeAssertionEncrypter()
	if err != nil || encrypter != nil || !stored.Encrypted {
		return encrypter, err
	}

	encrypter, err = req.elementEncrypter()
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("the assertion was sent encrypted, and the service provider %q has no encryption key now", req.serviceProviderMetadata.EntityID)
	}

	return encrypter, err
}

// spSSODescriptor returns the descriptor of the service provider whose AttributeConsumingService elements and
// encryption key are used for a query, which is its first. There is no AssertionConsumerService to pick it by.
func (req *QueryRequest) spSSODescriptor() *saml.SPSSODescriptor {
	if len(req.serviceProviderMetadata.SPSSODescriptors) == 0 {
		return &saml.SPSSODescriptor{}
	}

	return &req.serviceProviderMetadata.SPSSODescriptors[0]
}

// authnRequest returns an AuthnRequest for the service provider of the query with no request, so that an assertion is
// signed, saved and encrypted for it by the code that does so for single sign-on.
func (req *QueryRequest) authnRequest() *AuthnRequest {
	return &AuthnRequest{
		signing:                 exchangeOf(&req.signing),
		IDP:                     req.IDP,
		HTTPRequest:             req.HTTPRequest,
		serviceProviderMetadata: req.serviceProviderMetadata,
		spSSODescriptor:         req.spSSODescriptor(),
		Now:                     req.Now,
		serviceProviderChosen:   req.verified != nil,
	}
}

// newAssertion returns an assertion about the principal that nameID names, for the service provider of the
// query, with no statements. Its Subject is the NameID of the query, so that it strongly matches (SAMLCore
// §3.3.4), and has no SubjectConfirmation, as the assertion is not for presenting to anyone.
func (req *QueryRequest) newAssertion(nameID *saml.NameID) *saml.Assertion {
	return &saml.Assertion{
		// ASVS v5.0.0-11.5.1: the ID is 160 bits from a CSPRNG, so it can't be guessed or used twice.
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		IssueInstant: saml.RelaxedTime{Time: req.Now},
		Version:      "2.0",
		Issuer: saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest)),
		},
		Subject: &saml.Subject{NameID: nameID},
		Conditions: &saml.Conditions{
			NotBefore:    saml.RelaxedTime{Time: req.Now.Add(-time.Duration(req.IDP.clockSkew(samlcore.RequestContext(req.HTTPRequest))))},
			NotOnOrAfter: saml.RelaxedTime{Time: req.Now.Add(req.IDP.maxIssueDelay(samlcore.RequestContext(req.HTTPRequest)))},
			// ASVS v5.0.0-9.2.4: the assertion is restricted to the service provider that asked, so that it can't be
			// used at another one.
			AudienceRestrictions: []saml.AudienceRestriction{
				{Audiences: []saml.Audience{{Value: req.serviceProviderMetadata.EntityID}}},
			},
		},
	}
}

// issueAssertion signs assertion, saves it in the AssertionStore, and encrypts it if the service provider has
// an encryption key and the IssuancePolicy allows, as single sign-on does. The NameID of its Subject is sent as an
// EncryptedID if encryptedID, which is when the query named the principal with one.
func (req *QueryRequest) issueAssertion(assertion *saml.Assertion, encryptedID bool) ([]*etree.Element, error) {
	shell := req.authnRequest()
	shell.Assertion = assertion
	shell.encryptedIDRequested = encryptedID

	// What the service provider may not do with the assertion of single sign-on, it may not do with this one.
	issuance, err := shell.Issuance(nil)
	if err != nil {
		return nil, fmt.Errorf("cannot make the assertion: %w", err)
	}

	if assertion.Conditions != nil {
		assertion.Conditions.ProxyRestriction = cloneProxyRestriction(issuance.ProxyRestriction)
		assertion.Conditions.OneTimeUse = oneTimeUse(issuance)
	}

	if err := shell.MakeAssertionEl(); err != nil {
		return nil, fmt.Errorf("cannot make the assertion: %w", err)
	}

	req.issued = assertion

	return []*etree.Element{shell.assertionEl}, nil
}

// writeResponse answers the request on w with a signed Response in a SOAP envelope, which has the given status
// and assertions. It has no Destination, as it goes back on the connection of the request, and no InResponseTo
// when the ID of the request is not valid. SAMLProfiles §6.4.2 requires the Issuer.
func (req *QueryRequest) writeResponse(w http.ResponseWriter, status saml.Status, assertions []*etree.Element) error {
	response := &saml.Response{
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: req.Now},
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest)),
		},
		Status: status,
	}

	if samlcore.IsValidAuthnRequestID(req.id) {
		response.InResponseTo = req.id
	}

	element := func() (*etree.Element, error) {
		el, err := response.Element()
		if err != nil {
			return nil, err
		}

		for _, assertion := range assertions {
			el.AddChild(assertion)
		}

		return el, nil
	}

	// ASVS v5.0.0-4.1.5: the response is signed as well as sent over the transport of the request.
	signingContext, err := req.IDP.exchangeSigningContext(req.HTTPRequest, req.serviceProviderMetadata, exchangeOf(&req.signing))
	if err != nil {
		return err
	}

	el, err := element()
	if err != nil {
		return err
	}

	if response.Signature, err = samlcore.SignEnveloped(signingContext, el); err != nil {
		return err
	}

	if el, err = element(); err != nil {
		return err
	}

	var plaintext func() []byte
	if req.issued != nil && len(assertions) != 0 {
		plaintext = func() []byte { return plaintextAssertion(req.issued) }
	}

	return req.IDP.writeTracedSOAPResponse(w, req.HTTPRequest, traceEntityID(req.serviceProviderMetadata), el, plaintext)
}

// saveAssertion saves the signed assertion of req in the AssertionStore of the identity provider, if it has
// one, with whether it is sent encrypted as a whole. A failure is reported as an EventStore, and doesn't stop the
// assertion being issued.
func (req *AuthnRequest) saveAssertion(signedAssertionEl *etree.Element, encrypted bool) {
	if req.IDP == nil || req.IDP.Store.GetAssertionStore(samlcore.RequestContext(req.HTTPRequest)) == nil || req.serviceProviderMetadata == nil {
		return
	}

	var notOnOrAfter time.Time
	if req.Assertion.Conditions != nil {
		notOnOrAfter = req.Assertion.Conditions.NotOnOrAfter.Time
	}

	err := req.IDP.Store.GetAssertionStore(samlcore.RequestContext(req.HTTPRequest)).SaveAssertion(samlcore.RequestContext(req.HTTPRequest), &StoredAssertion{
		Assertion:       signedAssertionEl.Copy(),
		ServiceProvider: req.serviceProviderMetadata.EntityID,
		NotOnOrAfter:    notOnOrAfter,
		Encrypted:       encrypted,
	})
	if err != nil {
		req.warn(saml.EventStore, saml.ErrServerError.WithDebugf("failed to save assertion: %s", err).WithWrap(err))
	}
}

// addQueryMetadata adds the services of the assertion query and request protocol to the metadata, each only
// when its URL is set and what it needs is there: an AttributeAuthorityDescriptor (SAMLMeta §2.4.7) and an
// AuthnAuthorityDescriptor (SAMLMeta §2.4.5) with a QuerySessionProvider, and an AssertionIDRequestService in
// those and in the IDPSSODescriptor (SAMLMeta §2.4.3) with an AssertionStore: one on the SOAP binding, and one on
// the URI binding with a URIRequesterAuthenticator too (SAMLBind §3.7.5.5).
func (idp *Provider) addQueryMetadata(ctx context.Context, ed *saml.EntityDescriptor, keyDescriptors []saml.KeyDescriptor, nameIDFormats []saml.NameIDFormat) {
	queries := idp.Store.GetQuerySessionProvider(ctx) != nil

	role := saml.RoleDescriptor{
		ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
		KeyDescriptors:             keyDescriptors,
	}

	var assertionIDRequestServices []saml.Endpoint
	if idp.Store.GetAssertionStore(ctx) != nil && samlcore.UrlString(idp.Config.GetAssertionIDRequestServiceURL(ctx)) != "" {
		assertionIDRequestServices = []saml.Endpoint{{Binding: saml.SOAPBinding, Location: samlcore.UrlString(idp.Config.GetAssertionIDRequestServiceURL(ctx))}}
	}

	if idp.assertionURIEnabled(ctx) {
		assertionIDRequestServices = append(assertionIDRequestServices, saml.Endpoint{Binding: saml.URIBinding, Location: samlcore.UrlString(idp.Config.GetAssertionURIURL(ctx))})
	}

	ed.IDPSSODescriptors[0].AssertionIDRequestServices = assertionIDRequestServices

	if queries && samlcore.UrlString(idp.Config.GetAuthnQueryServiceURL(ctx)) != "" {
		ed.AuthnAuthorityDescriptors = []saml.AuthnAuthorityDescriptor{{
			RoleDescriptor:             role,
			AuthnQueryServices:         []saml.Endpoint{{Binding: saml.SOAPBinding, Location: samlcore.UrlString(idp.Config.GetAuthnQueryServiceURL(ctx))}},
			AssertionIDRequestServices: assertionIDRequestServices,
			NameIDFormats:              nameIDFormats,
		}}
	}

	if queries && samlcore.UrlString(idp.Config.GetAttributeServiceURL(ctx)) != "" {
		ed.AttributeAuthorityDescriptors = []saml.AttributeAuthorityDescriptor{{
			RoleDescriptor:             role,
			AttributeServices:          []saml.Endpoint{{Binding: saml.SOAPBinding, Location: samlcore.UrlString(idp.Config.GetAttributeServiceURL(ctx))}},
			AssertionIDRequestServices: assertionIDRequestServices,
			NameIDFormats:              nameIDFormats,
		}}
	}
}
