// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/xmlutil"
)

// queryKind is a kind of request of the assertion query and request protocol (SAMLCore §3.3) that the service provider
// sends to the identity provider on the SOAP binding (SAMLProf §6).
type queryKind struct {
	// message is the local name of the request.
	message string

	// service is the local name of the endpoint element in metadata that the request is sent to.
	service string

	// description and action name the request and what it does in an error.
	description, action string

	// failure is the error of a request that could not be sent or had no answer.
	failure *StatusError
}

// queryRole is a role descriptor of the identity provider that lists endpoints of a queryKind.
type queryRole struct {
	// name is the local name of the role descriptor.
	name string

	// keyDescriptors are the keys of the role, which are the ones it signs with and that the NameID of a query to it
	// is encrypted to (SAMLMeta §2.4.1).
	keyDescriptors []KeyDescriptor

	// endpoints are the endpoints of the role for the kind of request, on any binding.
	endpoints []Endpoint
}

// roles returns the role descriptors of metadata that may list an endpoint of the kind of request, in the order that
// they are looked in. An AttributeService is listed by an AttributeAuthorityDescriptor (SAMLMeta §2.4.7), and an
// AuthnQueryService by an AuthnAuthorityDescriptor (§2.4.5). An AssertionIDRequestService may be listed by either, and
// by an IDPSSODescriptor (§2.4.3), which is looked in first, as the assertions whose IDs a service provider knows are
// mostly those of single sign-on.
func (kind *queryKind) roles(metadata *EntityDescriptor) []queryRole {
	var roles []queryRole

	if kind == assertionIDRequestKind {
		for i := range metadata.IDPSSODescriptors {
			descriptor := &metadata.IDPSSODescriptors[i]
			roles = append(roles, queryRole{"IDPSSODescriptor", descriptor.KeyDescriptors, descriptor.AssertionIDRequestServices})
		}
	}

	if kind == authnQueryKind || kind == assertionIDRequestKind {
		for i := range metadata.AuthnAuthorityDescriptors {
			descriptor := &metadata.AuthnAuthorityDescriptors[i]

			endpoints := descriptor.AuthnQueryServices
			if kind == assertionIDRequestKind {
				endpoints = descriptor.AssertionIDRequestServices
			}

			roles = append(roles, queryRole{"AuthnAuthorityDescriptor", descriptor.KeyDescriptors, endpoints})
		}
	}

	if kind == attributeQueryKind || kind == assertionIDRequestKind {
		for i := range metadata.AttributeAuthorityDescriptors {
			descriptor := &metadata.AttributeAuthorityDescriptors[i]

			endpoints := descriptor.AttributeServices
			if kind == assertionIDRequestKind {
				endpoints = descriptor.AssertionIDRequestServices
			}

			roles = append(roles, queryRole{"AttributeAuthorityDescriptor", descriptor.KeyDescriptors, endpoints})
		}
	}

	return roles
}

// queryAuthority returns the first role in IDPMetadata with an endpoint of the kind of request on the SOAP binding, and
// the location of that. If location isn't empty, it must be the one of the endpoint.
func (sp *ServiceProvider) queryAuthority(kind *queryKind, location string) (*queryRole, string, error) {
	roles := kind.roles(sp.metadata)

	for i := range roles {
		for _, endpoint := range roles[i].endpoints {
			if endpoint.Binding == SOAPBinding && (location == "" || endpoint.Location == location) {
				return &roles[i], endpoint.Location, nil
			}
		}
	}

	return nil, "", responseFailure(kind.failure, errNoIDPEndpoint(kind.service, SOAPBinding))
}

// queryAuthoritySigningCerts returns the certificates that the role at location which serves the kind of request signs
// with. The metadata may have changed since the request was made, and may then list another one first.
func (sp *ServiceProvider) queryAuthoritySigningCerts(kind *queryKind, location string) ([]*x509.Certificate, error) {
	role, _, err := sp.queryAuthority(kind, location)
	if err != nil {
		return nil, err
	}

	certs, err := signingCertsOf(role.keyDescriptors)
	if err == nil && len(certs) == 0 {
		err = fmt.Errorf("cannot find any signing certificate in the %s", role.name)
	}

	return certs, err
}

// queryDestination returns the role that a new request of the kind is sent to, and the location of its endpoint, which
// must be https, or http on a loopback host unless AllowInsecureQuery is set.
func (sp *ServiceProvider) queryDestination(ctx context.Context, kind *queryKind) (*queryRole, string, error) {
	role, location, err := sp.queryAuthority(kind, "")
	if err != nil {
		return nil, "", err
	}

	if !isSecureEndpointLocation(location) && (!sp.Config.GetAllowInsecureQuery(ctx) || endpointScheme(location) != "http") {
		return nil, "", responseFailure(kind.failure, fmt.Errorf("cannot %s at %q: %w", kind.action, location, ErrInsecureEndpoint))
	}

	return role, location, nil
}

// newQueryHeader returns the common content of a new request to location, with the service provider as its Issuer,
// which SAMLProf §6.4.1 requires.
func (sp *ServiceProvider) newQueryHeader(ctx context.Context, location string) RequestAbstractType {
	return RequestAbstractType{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: sp.now(ctx)},
		Destination:  location,
		Issuer: &Issuer{
			Format: string(EntityNameIDFormat),
			Value:  firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx))),
		},
	}
}

// newQuerySubject returns the Subject of a query to role about the principal that nameID identifies. One of the
// persistent format is sent with both of its qualifiers, which are the two providers if it has none, as only the issuer
// of the identifier may leave out the NameQualifier (SAMLCore §8.3.7). With EncryptNameID it is sent as an EncryptedID,
// encrypted to the key of role.
func (sp *ServiceProvider) newQuerySubject(ctx context.Context, nameID NameID, role *queryRole) (*Subject, error) {
	nameID = sp.withPersistentQualifiers(ctx, nameID)

	if !sp.Config.GetEncryptNameID(ctx) {
		return &Subject{NameID: &nameID}, nil
	}

	encrypter, err := encrypterTo(sp.metadata.EntityID, role.keyDescriptors)
	if err != nil {
		return nil, err
	}

	encryptedID, err := encrypter.encryptNameID(&nameID)
	if err != nil {
		return nil, fmt.Errorf("cannot encrypt the NameID: %w", err)
	}

	return &Subject{EncryptedID: encryptedID}, nil
}

// signNewQuery signs a request that was just made, if the service provider has a Key or a SignatureMethod. It is made
// whole first, as SAMLCore §6.2 has an EncryptedID encrypted before the signature covers it. Without a Key, HTTPClient
// must authenticate the service provider, such as with a TLS client certificate (SAMLProf §6.3.1).
func (sp *ServiceProvider) signNewQuery(ctx context.Context, message signableMessage) error {
	if sp.Config.GetSignatureMethod(ctx) == "" && isNilPrivateKey(sp.Config.GetKey(ctx)) {
		return nil
	}

	return sp.signQuery(ctx, message)
}

// signQuery adds the Signature element to message, in place of any that it has. It signs with SignatureMethod, or the
// default for the type of Key if that is empty.
func (sp *ServiceProvider) signQuery(ctx context.Context, message signableMessage) error {
	el := message.Element()

	signingContext, err := sp.signingContextOf(ctx, el.SelectAttrValue("Destination", ""), el.Tag)
	if err != nil {
		return err
	}

	_, err = signMessageEnveloped(signingContext, message)

	return err
}

// sendQuery sends envelope, a request of the kind, to location on the SOAP binding with HTTPClient, and returns the
// answer.
func (sp *ServiceProvider) sendQuery(ctx context.Context, kind *queryKind, location string, envelope *etree.Element) ([]byte, error) {
	response, err := sp.postSOAP(ctx, location, envelope, kind.failure)
	if err != nil {
		return nil, fmt.Errorf("cannot %s: %w", kind.action, err)
	}

	return response, nil
}

// parseQueryResponse returns the assertions of soapResponseXML, the SOAP envelope that the role at destination
// answered the request of the kind whose ID is requestID with, decrypted, with every signature verified, and without
// their SubjectConfirmations. It validates everything but the content of the assertions, as
// ParseXMLAttributeQueryResponse describes, and returns the time it is validated at, which they are validated at.
func (sp *ServiceProvider) parseQueryResponse(ctx context.Context, kind *queryKind, soapResponseXML []byte, requestID, destination string) ([]Assertion, time.Time, error) {
	if requestID == "" {
		return nil, time.Time{}, responseFailure(ErrInResponseToMismatch, fmt.Errorf("there is no %s with an ID that the response could answer", kind.description))
	}

	signingCerts := func() ([]*x509.Certificate, error) { return sp.queryAuthoritySigningCerts(kind, destination) }

	responseEl, err := parseSOAPResponse(soapResponseXML, "Response")
	if err != nil {
		return nil, time.Time{}, err
	}

	receivedEl, requirement := responseEl, signatureRequired

	// SAMLCore §3.2.2: nothing in a response whose signature is invalid may be relied on.
	switch verifiedEl, err := sp.verifySignatureOfRole(ctx, receivedEl, signingCerts); err {
	case nil:
		responseEl, requirement = verifiedEl, signatureNotRequired
	case errSignatureElementNotPresent:
	default:
		return nil, time.Time{}, err
	}

	var response Response
	if err := unmarshalElement(responseEl, &response); err != nil {
		return nil, time.Time{}, responseFailure(ErrMalformedRequest, fmt.Errorf("cannot unmarshal response: %w", err))
	}

	now := sp.now(ctx)

	if err := sp.validateQueryResponse(ctx, kind, &response, requestID, now); err != nil {
		return nil, time.Time{}, err
	}

	assertions, err := sp.openQueriedAssertions(ctx, responseEl, receivedEl, requirement, signingCerts)
	if err != nil {
		return nil, time.Time{}, err
	}

	return assertions, now, nil
}

// validateQueryResponse checks everything in the Response but its signature and its assertions.
func (sp *ServiceProvider) validateQueryResponse(ctx context.Context, kind *queryKind, response *Response, requestID string, now time.Time) error {
	if err := checkAnswerVersion("response", response.Version); err != nil {
		return err
	}

	if response.InResponseTo != requestID {
		return responseFailure(ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match the ID of the %s (expected %q)", kind.description, requestID))
	}

	if err := sp.checkResponseInstant(ctx, "response", response.IssueInstant.Time, now); err != nil {
		return err
	}

	// SAMLProf §6.4.2 requires the Issuer, and that its Format is that of an entity.
	if response.Issuer == nil || response.Issuer.Value != sp.metadata.EntityID {
		return responseFailure(ErrIssuerMismatch, fmt.Errorf("response Issuer does not match the IDP metadata (expected %q)", sp.metadata.EntityID))
	}

	if err := checkIssuerFormat("the response", response.Issuer); err != nil {
		return responseFailure(ErrIssuerMismatch, err)
	}

	// SAMLCore §3.2.2 has a Destination that isn't where the message was received be refused.
	if entityID := firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx))); !slices.Contains([]string{"", entityID, urlString(sp.Config.GetAcsURL(ctx))}, response.Destination) {
		return responseFailure(ErrDestinationMismatch, fmt.Errorf("`Destination` is not the service provider (destination %q, expected %q)", untrustedValue(response.Destination), entityID))
	}

	if response.Status.StatusCode.Value != StatusSuccess {
		return StatusErrorFromStatus(response.Status)
	}

	return nil
}

// openQueriedAssertions returns the assertions in responseEl in their order, decrypted and with every signature verified.
// receivedEl is the same Response as it was received (see receivedChildren). With signatureRequired there must be at least
// one, and each must be signed, as nothing else authenticates the answer.
func (sp *ServiceProvider) openQueriedAssertions(ctx context.Context, responseEl, receivedEl *etree.Element, requirement signatureRequirement, signingCerts func() ([]*x509.Certificate, error)) ([]Assertion, error) {
	assertionEls, receivedEls, err := receivedChildren(responseEl, receivedEl, samlAssertionNS, "Assertion")
	if err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	var (
		assertions []Assertion
		next       int
	)

	for _, el := range responseEl.ChildElements() {
		var received *etree.Element

		// The plaintext assertions are children of responseEl in its order, so each is the next of assertionEls.
		switch {
		case next < len(assertionEls) && assertionEls[next] == el:
			received = receivedEls[next]
			next++
		case el.Tag == "EncryptedAssertion" && el.NamespaceURI() == samlAssertionNS:
			if el, err = sp.decryptAssertion(ctx, el, requirement == signatureNotRequired); err != nil {
				return nil, err
			}

			received = el
		default:
			continue
		}

		assertion, err := sp.openQueriedAssertion(ctx, el, received, requirement, signingCerts)
		if err != nil {
			return nil, err
		}

		assertions = append(assertions, *assertion)
	}

	if len(assertions) == 0 && requirement == signatureRequired {
		return nil, responseFailure(ErrSignatureRequired, errors.New("the response is not signed and has no assertion"))
	}

	return assertions, nil
}

// openQueriedAssertion returns the assertion in assertionEl once its signature is verified, without its
// SubjectConfirmations. Those are not used, so one that can't be decrypted or isn't supported is no reason to refuse it.
func (sp *ServiceProvider) openQueriedAssertion(ctx context.Context, assertionEl, receivedEl *etree.Element, requirement signatureRequirement, signingCerts func() ([]*x509.Certificate, error)) (*Assertion, error) {
	assertionEl, err := sp.verifyAssertion(ctx, assertionEl, receivedEl, requirement, signingCerts)
	if err != nil {
		return nil, err
	}

	subjectEls, err := xmlutil.FindChildren(assertionEl, samlAssertionNS, "Subject")
	if err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	for _, subjectEl := range subjectEls {
		confirmationEls, err := xmlutil.FindChildren(subjectEl, samlAssertionNS, "SubjectConfirmation")
		if err != nil {
			return nil, responseFailure(ErrMalformedRequest, err)
		}

		for _, confirmationEl := range confirmationEls {
			subjectEl.RemoveChild(confirmationEl)
		}
	}

	return sp.openAssertion(ctx, assertionEl)
}

// validateQueriedAssertion checks that the assertion is about the principal that nameID identifies, and that it is valid
// now and for this service provider.
func (sp *ServiceProvider) validateQueriedAssertion(ctx context.Context, kind *queryKind, assertion *Assertion, nameID NameID, now time.Time) error {
	if err := checkAnswerVersion("assertion", assertion.Version); err != nil {
		return err
	}

	if err := sp.validateAssertionIssue(ctx, assertion, now); err != nil {
		return err
	}

	if assertion.Subject == nil || assertion.Subject.NameID == nil {
		return responseFailure(ErrInvalidResponse, errors.New("assertion Subject has no NameID"))
	}

	// The identifiers are not in the error, as a persistent one must not be logged (SAMLCore §8.3.7).
	if !sp.sameQueriedNameID(ctx, nameID, *assertion.Subject.NameID) {
		return responseFailure(ErrInvalidResponse, fmt.Errorf("assertion Subject is not the NameID of the %s", kind.description))
	}

	return sp.validateConditions(ctx, assertion, now)
}

// checkAnswerVersion returns an error unless version, that of what, is 2.0. An assertion of another major version must not
// be processed, and can't be in a response of version 2.0 (SAMLCore §4.1.2, §4.1.3.3).
func checkAnswerVersion(what, version string) error {
	if version != "2.0" {
		return responseFailure(ErrVersionMismatch, fmt.Errorf("the version of the %s is %q, not 2.0", what, version))
	}

	return nil
}

// sameQueriedNameID reports whether two identifiers are identical, as SAMLCore §3.3.4 defines it, with the values that the
// specification gives to what they omit.
func (sp *ServiceProvider) sameQueriedNameID(ctx context.Context, queried, asserted NameID) bool {
	queried, asserted = sp.withPersistentQualifiers(ctx, queried), sp.withPersistentQualifiers(ctx, asserted)

	if isUnspecifiedNameIDFormat(queried.Format) && isUnspecifiedNameIDFormat(asserted.Format) {
		queried.Format, asserted.Format = "", ""
	}

	return queried == asserted
}

// withPersistentQualifiers returns nameID with the qualifiers that a persistent identifier between the identity provider
// and this service provider may omit (SAMLCore §8.3.7). Those of another format have no such default.
func (sp *ServiceProvider) withPersistentQualifiers(ctx context.Context, nameID NameID) NameID {
	if nameID.Format == string(PersistentNameIDFormat) {
		nameID.NameQualifier = firstSet(nameID.NameQualifier, sp.metadata.EntityID)
		nameID.SPNameQualifier = firstSet(nameID.SPNameQualifier, firstSet(sp.Config.GetEntityID(ctx), urlString(sp.Config.GetMetadataURL(ctx))))
	}

	return nameID
}
