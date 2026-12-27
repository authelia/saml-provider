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
	"os"
	"slices"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// NameIDMappingProvider is an optional interface of a NameIDProvider, which is required to serve a
// NameIDMappingRequest (SAMLCore §3.8, SAMLProfiles §7). The NameIDProvider issues the identifiers, so it is
// what can tell which principal one of them names, and what that principal is called elsewhere. Without it
// those requests receive a Responder status with RequestUnsupported, and the metadata lists no
// NameIDMappingService.
type NameIDMappingProvider interface {
	// MapNameID returns the identifier, for the service provider in req.TargetMetadata, of the principal that
	// req.Request.NameID names for the requester in req.ServiceProviderMetadata. The request has been verified
	// to come from that requester, whose server made it, with no browser cookies, and the
	// NameIDMappingPolicy has allowed it to obtain identifiers of the target.
	//
	// The identifier of the request was decrypted if it was an EncryptedID. Its SPNameQualifier, when present,
	// names the requester or an affiliation it is a member of, and when omitted means the requester. It may be
	// of the transient format. MapNameID must return an error that wraps ErrUnknownPrincipal, or a nil NameID,
	// unless it is an identifier that the identity provider issued for that requester or affiliation and
	// still uses.
	//
	// The NameID returned must be of the format req.Format, or of a format that the provider chooses when
	// that is empty. Its empty Format, NameQualifier and SPNameQualifier are filled in, as for an assertion,
	// and its SPProvidedID must be what the target last set, if anything (SAMLCore §8.3.7). An identifier
	// that doesn't exist yet may only be created when req.AllowCreate is set (SAMLCore §3.4.1.1). An error
	// that wraps ErrInvalidNameIDPolicy says that no such identifier can be supplied, and sends Requester
	// with InvalidNameIDPolicy; any other error sends Responder. No error is sent to the requester.
	//
	// When req.Unidentified is set, the request named nobody, such as with an EncryptedID that couldn't be
	// decrypted, and req.Request.NameID is a random identifier that was never issued. MapNameID is still
	// called, so that such a request takes as long as one for an unknown principal, and what it returns is
	// ignored.
	MapNameID(ctx context.Context, r *http.Request, req *NameIDMappingRequest) (*saml.NameID, error)
}

// NameIDMappingPolicy is an interface used by Provider to decide which requester may obtain the identifiers that a
// principal has at which service provider, with a NameIDMappingRequest. It is the Config.NameIDMappingPolicy field;
// without one every request is refused.
type NameIDMappingPolicy interface {
	// AllowNameIDMapping reports whether requester, which has been verified to have made the request, may
	// obtain the identifier of a principal for target. They are the same entity when the requester asks for
	// its own identifier in another format. It is asked before the principal is identified, and the answer
	// to a refused request doesn't tell whether the principal or the target exists.
	AllowNameIDMapping(ctx context.Context, r *http.Request, requester, target *saml.EntityDescriptor) bool
}

// DefaultNameIDMappingPolicy is a NameIDMappingPolicy which allows what Targets lists. With nothing listed it
// refuses every request.
type DefaultNameIDMappingPolicy struct {
	// Targets maps the entity ID of a requester to the entity IDs of the service providers whose identifiers
	// it may obtain. A requester may only obtain its own identifiers in another format if it lists itself.
	Targets map[string][]string
}

// AllowNameIDMapping implements NameIDMappingPolicy.
//
// ASVS v5.0.0-8.2.1, v5.0.0-8.2.2: a requester may only obtain identifiers of the service providers that it is listed
// with, and of none by default.
func (p DefaultNameIDMappingPolicy) AllowNameIDMapping(_ context.Context, _ *http.Request, requester, target *saml.EntityDescriptor) bool {
	return slices.Contains(p.Targets[requester.EntityID], target.EntityID)
}

// NameIDMappingRequest is used by Provider to handle a single NameIDMappingRequest.
type NameIDMappingRequest struct {
	IDP           *Provider
	HTTPRequest   *http.Request
	RequestBuffer []byte

	// Request is the request. Once the principal is identified its NameID is the identifier of the principal,
	// decrypted if the request held an EncryptedID.
	Request saml.NameIDMappingRequest

	// serviceProviderMetadata is the metadata of the requester.
	serviceProviderMetadata *saml.EntityDescriptor

	// TargetMetadata is the metadata of the service provider whose identifier is requested: the one that the
	// SPNameQualifier of the NameIDPolicy names, or the requester when it names none (SAMLCore §3.4.1.1).
	// The mapped identifier is encrypted to it.
	TargetMetadata *saml.EntityDescriptor

	// Format is the format of the identifier that is requested, or empty when the NameIDPolicy leaves it
	// open: when it has no Format, or the unspecified one, or the encrypted one, which only asks for an
	// EncryptedID and so for what every response holds.
	Format string

	// AllowCreate is whether the NameIDPolicy allows an identifier to be created for the request.
	AllowCreate bool

	Now time.Time

	// NameIDEncrypted is whether the request identified the principal with an EncryptedID.
	NameIDEncrypted bool

	// Unidentified is whether the identifier of the request can't be one that the identity provider shares
	// with the requester: an EncryptedID that couldn't be decrypted, or an identifier of another service
	// provider or of another identity provider. Request.NameID is then a random identifier that was never
	// issued, and the request is answered as one for an unknown principal is. See NameIDMappingProvider.
	Unidentified bool

	// verifiedEl is the element of the request that its signature covers, which the EncryptedID is taken
	// from.
	verifiedEl *etree.Element

	// signing holds the keys that the answer is signed with. See signingExchange.
	signing *signingExchange
}

// ServiceProviderMetadata returns the metadata of the requester, which is nil until the request is validated. It is what
// the storage returned and not a copy, so it must not be changed.
func (req *NameIDMappingRequest) ServiceProviderMetadata() *saml.EntityDescriptor {
	return req.serviceProviderMetadata
}

func (req *NameIDMappingRequest) header() *saml.RequestAbstractType {
	return &req.Request.RequestAbstractType
}

// Validate checks that the request is valid and carries an enveloped signature by its issuer, or that the
// SOAPRequesterAuthenticator authenticates its issuer by the binding, which is how the requester authenticates
// itself on the SOAP binding (SAMLProfiles §7.4.1), and assigns the Request and
// ServiceProviderMetadata properties. An error which carries a status, as RequestStatus reports, is answered
// with it, and any other with Requester and RequestDenied. It doesn't decide whether the mapping is allowed, or
// identify the principal.
//
// The last check consumes the ID of the request in the ReplayStore of the identity provider (SAMLSec §6.1.2), so
// Validate returns nil once for a request, and a replay gets an error that wraps ErrReplayed and carries a
// Requester status with RequestDenied.
func (req *NameIDMappingRequest) Validate() error {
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
	root, err := parseRequestRoot(req.RequestBuffer, "NameIDMappingRequest")
	if err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	// The size is limited and the XML validated above, as for a LogoutRequest, into a fixed type.
	//
	// ASVS v5.0.0-1.5.2: untrusted XML is only deserialized into a fixed type, which it can't choose.
	if err = xml.Unmarshal(req.RequestBuffer, &req.Request); err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	if err = checkRequestTrust(req.header()); err != nil {
		return saml.ErrMalformedRequest.WithDebugError(err)
	}

	// ASVS v5.0.0-9.1.1: the requester is authenticated before the content of the request is acted on.
	if err = req.verifyRequester(root); err != nil {
		return statusErrorOr(err, saml.ErrInvalidSignature)
	}

	if err = checkRequestHeaderStage(req.header(), req.IDP.clockSkew(samlcore.RequestContext(req.HTTPRequest)), req.IDP.maxIssueDelay(samlcore.RequestContext(req.HTTPRequest)), req.Now, samlcore.UrlString(req.IDP.Config.GetNameIDMappingURL(samlcore.RequestContext(req.HTTPRequest)))); err != nil {
		return err
	}

	if err = req.readNameIDPolicy(); err != nil {
		return err
	}

	// ASVS v5.0.0-6.8.3: a request is only accepted once while it is valid, as its ID is consumed.
	return checkRequestHeaderReplay(req.header(), req.IDP, req.HTTPRequest, replayKindNameIDMappingRequest)
}

// verifyRequester authenticates the service provider of the Issuer of the request, whose root element is given, by
// its enveloped signature or the transport, and assigns ServiceProviderMetadata, and Request from the content that
// is authenticated, with the trust checks repeated on it.
func (req *NameIDMappingRequest) verifyRequester(root *etree.Element) error {
	serviceProviderID := req.Request.Issuer.Value

	var err error

	if req.serviceProviderMetadata, req.verifiedEl, err = req.IDP.verifySOAPRequester(req.HTTPRequest, root, serviceProviderID); err != nil {
		return err
	}

	// ASVS v5.0.0-9.1.1: only the content that the signature covers is used, so what was read before it was verified is
	// replaced.
	req.Request = saml.NameIDMappingRequest{}
	if err = samlcore.UnmarshalElement(req.verifiedEl, &req.Request); err != nil {
		return err
	}

	if err = checkRequestTrust(req.header()); err != nil {
		return err
	}

	if req.Request.Issuer.Value != serviceProviderID {
		return errors.New("signed request has a different issuer")
	}

	return nil
}

// readNameIDPolicy assigns Format and AllowCreate from the NameIDPolicy of the verified request, which SAMLCore
// §3.8.1 requires.
func (req *NameIDMappingRequest) readNameIDPolicy() error {
	policies, err := xmlutil.FindChildren(req.verifiedEl, xmlutil.SAMLProtocolNS, "NameIDPolicy")
	if err != nil || len(policies) != 1 || req.Request.NameIDPolicy == nil {
		return saml.ErrRequestDenied.WithDebug("request does not have exactly one NameIDPolicy")
	}

	policy := req.Request.NameIDPolicy

	if policy.Format != nil && !samlcore.IsUnspecifiedNameIDFormat(*policy.Format) && *policy.Format != encryptedNameIDFormat {
		req.Format = *policy.Format
	}

	req.AllowCreate = policy.AllowCreate != nil && *policy.AllowCreate

	return nil
}

// MakeResponse returns the unsigned NameIDMappingResponse to the request with the given status and no
// identifier. It has no InResponseTo when the ID of the request is not valid.
func (req *NameIDMappingRequest) MakeResponse(status saml.Status) *saml.NameIDMappingResponse {
	response := &saml.NameIDMappingResponse{
		ID:           fmt.Sprintf("id-%x", samlcore.RandomBytes(20)),
		Version:      "2.0",
		IssueInstant: saml.RelaxedTime{Time: req.Now},
		// SAMLProfiles §7.4.2: the Issuer MUST be the responding identity provider.
		Issuer: &saml.Issuer{Format: string(saml.EntityNameIDFormat), Value: req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest))},
		Status: status,
	}

	if samlcore.IsValidAuthnRequestID(req.Request.ID) {
		response.InResponseTo = req.Request.ID
	}

	return response
}

// ServeNameIDMapping handles a SAML NameIDMappingRequest on the SOAP binding, at NameIDMappingURL, and answers
// on the same connection with a signed NameIDMappingResponse in a SOAP envelope (SAMLCore §3.8, SAMLProfiles
// §7). The request must carry an enveloped signature by its issuer, or have none and be authenticated by the
// SOAPRequesterAuthenticator (SAMLProfiles §7.4.1), and the issuer must be a service provider that the
// ServiceProviderProvider knows.
//
// The requester asks for the identifier that the principal it names has in the namespace of the service
// provider that the SPNameQualifier of its NameIDPolicy names, the target, or its own identifier in another
// format when it names none. The NameIDMappingPolicy decides whether it may; without one nothing is allowed. The
// identifier is found by the NameIDProvider, which must implement NameIDMappingProvider.
//
// The mapped identifier is always returned as an EncryptedID that is encrypted to the encryption key of the
// target, never in plaintext and never to the requester (SAMLCore §3.8, SAMLProfiles §7.4.2, §7.5). So a
// requester which is not the target can pass the identifier on to the target, and can't read it or correlate
// the principal with it. A target with no key that the EncryptionKeyEnforcer accepts can't be mapped
// to.
//
// Every SAML message gets a NameIDMappingResponse, which the schema requires to hold an identifier, so one with
// an error status holds an empty NameID:
//
//   - Requester with RequestUnsupported for a message that is not a NameIDMappingRequest, or a principal that
//     is identified with a BaseID;
//   - Requester with RequestDenied for a request that can't be verified, is expired, is for another
//     destination, or doesn't have exactly one identifier and one NameIDPolicy, and VersionMismatch for one of
//     another version;
//   - Responder with RequestUnsupported if the NameIDProvider is not a NameIDMappingProvider;
//   - Requester with InvalidNameIDPolicy if the target is unknown, can't be encrypted to or is not allowed by
//     the policy, which are not told apart, or if the provider can't supply the identifier (SAMLCore §3.8.3);
//   - Requester with UnknownPrincipal if the provider doesn't recognize the principal, if its identifier is
//     that of another service provider, or if it is an EncryptedID that can't be decrypted, which must not be
//     told apart from an unknown principal;
//   - Responder if the provider fails; and otherwise Success.
//
// A request that is not a POST gets StatusMethodNotAllowed, one that is not a SOAP 1.1 envelope gets a Client
// fault, and a failure to sign or write the response gets a Server fault, which is the rule of SAMLBind §3.2.3.3.
// A request whose sender is not verified gets the status codes of its error and nothing else.
//
// Each request is reported to the Observer as one EventNameIDMapping.
func (idp *Provider) ServeNameIDMapping(w http.ResponseWriter, r *http.Request) {
	idp.serve(w, r, saml.EventNameIDMapping, idp.serveNameIDMapping)
}

func (idp *Provider) serveNameIDMapping(w http.ResponseWriter, r *http.Request) {
	soap, ok := idp.receiveSOAPRequest(w, r, saml.EventNameIDMapping)
	if !ok {
		return
	}

	req := &NameIDMappingRequest{IDP: idp, HTTPRequest: r, RequestBuffer: soap.Body, Now: idp.now(samlcore.RequestContext(r))}

	var (
		response *saml.NameIDMappingResponse
		err      error
	)

	// ASVS v5.0.0-9.2.2: a message of another type than the service is for is refused.
	if soap.Message.Tag != "NameIDMappingRequest" || soap.Message.NamespaceURI() != xmlutil.SAMLProtocolNS {
		// MakeResponse answers it only if the ID is valid.
		req.Request.ID = soap.Message.SelectAttrValue("ID", "")
		err = saml.ErrRequestUnsupported.WithDebug("failed to handle name identifier mapping request: the message is not a NameIDMappingRequest")
	} else if err = req.Validate(); err == nil {
		response, err = idp.mapNameID(r, req)
	}

	state := req.state()

	if err != nil {
		response = req.MakeResponse(idp.status(r, err, state))
	}

	if writeErr := idp.writeSOAPMessage(w, r, req.serviceProviderMetadata, exchangeOf(&req.signing), response); writeErr != nil {
		err = saml.ErrServerError.WithDebugf("failed to write name identifier mapping response: %s", writeErr).WithWrap(writeErr)

		samlcore.WriteSOAPFault(w, &samlcore.SoapFault{Code: "Server", String: samlcore.SoapFaultStringProcessing})
	}

	state.SigningKeyID = req.signing.signedWith()

	// ASVS v5.0.0-16.3.3: each request is reported to the Observer with its outcome and who asked.
	idp.observe(r, state.Event(saml.EventNameIDMapping, err))
}

// state returns what is established of the request. The requester is established once its signature is verified.
func (req *NameIDMappingRequest) state() samlcore.RequestState {
	state := samlcore.RequestState{Respondable: req.verifiedEl != nil, Verified: req.verifiedEl != nil}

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

// mapNameID returns the unsigned response to the verified req, or the error whose status the response has. The
// target and the policy are decided before the principal is identified, so that a requester which may not map to
// a target learns nothing of any principal, and so does the key that the answer is encrypted to, so that nothing
// is looked up that couldn't be sent.
func (idp *Provider) mapNameID(r *http.Request, req *NameIDMappingRequest) (*saml.NameIDMappingResponse, error) {
	provider, ok := idp.nameIDProvider(samlcore.RequestContext(r)).(NameIDMappingProvider)
	if !ok {
		return nil, saml.ErrNotImplemented.WithDebug("cannot map name identifier: the name identifier provider does not implement NameIDMappingProvider")
	}

	encrypter, err := idp.nameIDMappingTarget(r, req)
	if err != nil {
		return nil, statusErrorOr(err, saml.ErrServerError)
	}

	subject, err := idp.identifySubject(r, req.verifiedEl, req.Request.NameID, req.serviceProviderMetadata, true)
	if err != nil {
		return nil, statusErrorOr(err, saml.ErrRequestDenied)
	}

	req.Request.NameID, req.NameIDEncrypted, req.Unidentified = subject.NameID, subject.Encrypted, subject.Unidentified

	// An identifier that was sent in plaintext and isn't one of the requester's is refused without asking the
	// provider, as the requester knows what it sent. One that was encrypted is still looked up, so that the
	// time taken doesn't tell what became of the ciphertext.
	if req.Unidentified && !req.NameIDEncrypted {
		return nil, saml.ErrUnknownPrincipal.WithDebug("the principal of the request is not identified")
	}

	// ASVS v5.0.0-11.2.5: the provider is asked although the EncryptedID could not be decrypted, so that the time taken
	// doesn't tell that it failed.
	nameID, err := provider.MapNameID(samlcore.RequestContext(r), r, req)

	// What the error of the provider says is not sent: every unknown principal is answered alike, and so is
	// every policy that can't be satisfied, and any other error is a failure of the identity provider.
	switch {
	case req.Unidentified:
		return nil, saml.ErrUnknownPrincipal.WithDebug("the principal of the request is not identified")
	case errors.Is(err, saml.ErrUnknownPrincipal):
		return nil, saml.ErrUnknownPrincipal.WithDebugError(err)
	case err == nil && nameID == nil:
		return nil, saml.ErrUnknownPrincipal.WithDebug("the name identifier mapping provider returned no identifier")
	case errors.Is(err, saml.ErrInvalidNameIDPolicy):
		return nil, saml.ErrInvalidNameIDPolicy.WithDebugError(err)
	case err != nil:
		return nil, saml.ErrServerError.WithDebugf("cannot map name identifier: %s", err).WithWrap(err)
	}

	mapped, err := req.completeMappedNameID(nameID)
	if err != nil {
		return nil, saml.ErrServerError.WithDebugf("cannot map name identifier: %s", err).WithWrap(err)
	}

	response := req.MakeResponse(saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}})

	// SAMLCore §6.2: the identifier is encrypted first, and the response which contains the EncryptedID is
	// then signed. If it can't be encrypted, it is not sent.
	//
	// ASVS v5.0.0-8.2.2, v5.0.0-16.5.3: the identifier is encrypted to the service provider that it is for, so that the
	// requester can't read it, and is not sent if it can't be.
	if response.EncryptedID, err = encrypter.EncryptNameID(mapped); err != nil {
		return nil, saml.ErrServerError.WithDebugf("cannot encrypt the mapped name identifier for %s: %s", req.TargetMetadata.EntityID, err).WithWrap(err)
	}

	return response, nil
}

// nameIDMappingTarget assigns TargetMetadata, has the NameIDMappingPolicy decide whether the requester may map to
// it, and returns the encrypter of the mapped identifier to it. An unknown target, one that the policy doesn't
// allow and one that can't be encrypted to are the same error to the requester, Requester with
// InvalidNameIDPolicy, which SAMLCore §3.8.3 defines for an identity provider that is unable or unwilling to
// supply an identifier in the requested namespace. An affiliation can't be a target, as it has no single key.
func (idp *Provider) nameIDMappingTarget(r *http.Request, req *NameIDMappingRequest) (*samlcore.ElementEncrypter, error) {
	refused := func(err error) error {
		return saml.ErrInvalidNameIDPolicy.WithDebugError(err)
	}

	req.TargetMetadata = req.serviceProviderMetadata

	if q := req.Request.NameIDPolicy.SPNameQualifier; q != nil && *q != "" && *q != req.serviceProviderMetadata.EntityID {
		target, err := idp.serviceProvider(r, *q)
		if errors.Is(err, os.ErrNotExist) {
			return nil, saml.ErrInvalidNameIDPolicy.WithDebug("the target service provider is unknown").WithWrap(err)
		} else if err != nil {
			return nil, fmt.Errorf("cannot find the target service provider: %w", err)
		}

		req.TargetMetadata = target
	}

	policy := idp.Config.GetNameIDMappingPolicy(samlcore.RequestContext(r))
	// ASVS v5.0.0-8.2.1: without a NameIDMappingPolicy every mapping is refused.
	if policy == nil {
		policy = DefaultNameIDMappingPolicy{}
	}

	if !policy.AllowNameIDMapping(samlcore.RequestContext(r), r, req.serviceProviderMetadata, req.TargetMetadata) {
		return nil, refused(fmt.Errorf("the policy does not allow a mapping to %s", req.TargetMetadata.EntityID))
	}

	encrypter, err := idp.serviceProviderElementEncrypter(samlcore.RequestContext(r), req.TargetMetadata)
	if err != nil {
		return nil, refused(fmt.Errorf("cannot encrypt to %s: %w", req.TargetMetadata.EntityID, err))
	}

	return encrypter, nil
}

// completeMappedNameID returns a copy of the NameID that the provider mapped to, with an empty Format, SPNameQualifier
// or NameQualifier filled with the requested format, the entity ID of the target or that of the identity provider if
// the format defines them, or with the SPNameQualifier alone if the NameIDPolicy of the request names one, as
// AuthnRequest.completeNameID does for an assertion. It returns an error for an identifier that is not what was
// requested and allowed: one with no value, of another format than the request names, or in the namespace of another
// service provider than the target.
//
// ASVS v5.0.0-2.2.3: the identifier must be of the format that was asked for, and in the namespace of the service
// provider that was allowed.
func (req *NameIDMappingRequest) completeMappedNameID(nameID *saml.NameID) (*saml.NameID, error) {
	mapped := *nameID

	if mapped.Value == "" {
		return nil, errors.New("the provider returned a NameID with no value")
	}

	if mapped.Format == "" {
		mapped.Format = req.Format
	}

	if mapped.Format == encryptedNameIDFormat || (req.Format != "" && mapped.Format != req.Format) {
		return nil, fmt.Errorf("the provider returned a NameID of the format %q, which is not the one requested", mapped.Format)
	}

	// SAMLCore §8.3.6: a NameID of the entity format has no qualifiers.
	if !nameIDFormatHasQualifiers(mapped.Format) {
		mapped.NameQualifier, mapped.SPNameQualifier, mapped.SPProvidedID = "", "", ""

		return &mapped, nil
	}

	if mapped.SPNameQualifier != "" && mapped.SPNameQualifier != req.TargetMetadata.EntityID {
		return nil, errors.New("the provider returned a NameID in the namespace of another service provider than the target")
	}

	// The namespace of the target is only implied by the format if it defines the qualifiers (SAMLCore §2.2.2), and is
	// otherwise only stated if the NameIDPolicy of the request names it.
	if !samlcore.NameIDFormatDefinesQualifiers(mapped.Format) {
		if policy := req.Request.NameIDPolicy; policy != nil && policy.SPNameQualifier != nil && *policy.SPNameQualifier != "" {
			mapped.SPNameQualifier = req.TargetMetadata.EntityID
		}

		return &mapped, nil
	}

	mapped.SPNameQualifier = req.TargetMetadata.EntityID

	if mapped.NameQualifier == "" {
		mapped.NameQualifier = req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest))
	}

	return &mapped, nil
}
