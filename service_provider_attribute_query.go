package saml

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/beevik/etree"
)

// AttributeQueryResult is the answer of an attribute authority to an AttributeQuery. It describes the principal that the
// query named, and says nothing of whether they are present or logged in, so it must never be used to start a session.
type AttributeQueryResult struct {
	// Assertions are those of the answer, decrypted. There is none if the attribute authority had nothing to state about
	// the principal, which it may not tell apart from a principal that it doesn't know (SAMLCore §3.3.4). Their
	// SubjectConfirmations are left out, as nothing has checked them.
	Assertions []Assertion

	// Attributes are those of every assertion, in the order of the answer.
	Attributes []Attribute
}

// QueryAttributes asks the attribute authority of the identity provider for the attributes of a principal, outside of
// single sign-on (SAMLProf §6), and returns its answer. It sends what MakeAttributeQuery returns on the SOAP binding
// with HTTPClient, and validates the answer as ParseXMLAttributeQueryResponse does.
//
// An error matches ErrAttributeQuery if there is no endpoint to ask or it did not answer, and otherwise one that
// InvalidResponseError describes. Its text is not for the user agent.
func (sp *ServiceProvider) QueryAttributes(ctx context.Context, nameID NameID, attributes ...Attribute) (*AttributeQueryResult, error) {
	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	query, err := sp.MakeAttributeQuery(nameID, attributes...)
	if err != nil {
		return nil, err
	}

	response, err := sp.postSOAP(ctx, query.Destination, query.SoapRequest(), ErrAttributeQuery)
	if err != nil {
		return nil, fmt.Errorf("cannot query attributes: %w", err)
	}

	return sp.ParseXMLAttributeQueryResponse(response, query, nameID)
}

// MakeAttributeQuery produces a new AttributeQuery object for the AttributeService on the SOAP binding that the metadata of
// the identity provider has (SAMLMeta §2.4.7), whose location is the Destination. QueryAttributes sends it too.
//
// The nameID must be the one of the assertion that the principal logged in with, with all of its attributes. One of the
// persistent format is sent with both of its qualifiers, which are the two providers if it has none, as only the issuer of
// the identifier may leave out the NameQualifier (SAMLCore §8.3.7). With EncryptNameID it is sent as an EncryptedID,
// encrypted to the key of the attribute authority.
//
// The attributes are those to return, and for one with Values only those values. None asks for all that the identity
// provider releases. Each must have a Name, and may be given only once (SAMLCore §3.3.2.3).
//
// It is signed if the service provider has a Key, with SignatureMethod or the default for the key. Without a Key,
// HTTPClient must authenticate the service provider, such as with a TLS client certificate (SAMLProf §6.4.1).
func (sp *ServiceProvider) MakeAttributeQuery(nameID NameID, attributes ...Attribute) (*AttributeQuery, error) {
	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, err
	}

	if nameID.Value == "" {
		return nil, errors.New("cannot make an AttributeQuery: the NameID is empty")
	}

	if err = checkQueriedAttributes(attributes); err != nil {
		return nil, fmt.Errorf("cannot make an AttributeQuery: %w", &responseError{status: ToStatusError(err)})
	}

	authority, location, err := sp.attributeAuthority("")
	if err != nil {
		return nil, err
	}

	if !isSecureEndpointLocation(location) && (!sp.AllowInsecureAttributeQuery || endpointScheme(location) != "http") {
		return nil, responseFailure(ErrAttributeQuery, fmt.Errorf("cannot query attributes at %q: %w", location, ErrInsecureEndpoint))
	}

	nameID = sp.withPersistentQualifiers(nameID)

	query := &AttributeQuery{
		ID:           fmt.Sprintf("id-%x", randomBytes(20)),
		Version:      "2.0",
		IssueInstant: RelaxedTime{Time: sp.now()},
		Destination:  location,
		Issuer: &Issuer{
			Format: string(EntityNameIDFormat),
			Value:  firstSet(sp.EntityID, sp.MetadataURL.String()),
		},
		Subject:    &Subject{NameID: &nameID},
		Attributes: attributes,
	}

	// SAMLCore §6.2: the NameID is encrypted first, and the signature then covers the EncryptedID.
	if sp.EncryptNameID {
		encrypter, err := encrypterTo(sp.IDPMetadata.EntityID, authority.KeyDescriptors)
		if err != nil {
			return nil, err
		}

		encryptedID, err := encrypter.encryptNameID(&nameID)
		if err != nil {
			return nil, fmt.Errorf("cannot encrypt the NameID: %w", err)
		}

		query.Subject = &Subject{EncryptedID: encryptedID}
	}

	if sp.SignatureMethod != "" || !isNilPrivateKey(sp.Key) {
		if err := sp.SignAttributeQuery(query); err != nil {
			return nil, err
		}
	}

	return query, nil
}

// SignAttributeQuery adds the `Signature` element to the `AttributeQuery`, in place of any that it has. It signs with
// SignatureMethod, or the default for the type of Key if that is empty.
func (sp *ServiceProvider) SignAttributeQuery(query *AttributeQuery) error {
	signingContext, err := sp.defaultSigningContext()
	if err != nil {
		return err
	}

	query.Signature = nil

	signedEl, err := signingContext.SignEnveloped(query.Element())
	if err != nil {
		return err
	}

	children := signedEl.ChildElements()
	query.Signature = children[len(children)-1]

	return nil
}

// ParseXMLAttributeQueryResponse validates soapResponseXML, the SOAP envelope that an attribute authority answered query
// with, for a caller that sends it themselves. The query is what MakeAttributeQuery returned, and nameID what it was given,
// as a query with an EncryptedID doesn't have it.
//
// The answer must be a Response to that query, issued recently by the identity provider (SAMLProf §6.4.2) with a status of
// success. It must be signed, or else have at least one assertion and each of them signed, and every signature that it has
// must be valid. The signature is by a signing key of the AttributeAuthorityDescriptor that the query was sent to, which are the keys
// of that role (SAMLMeta §2.4.1), and never by one that only another role has. IDPCertificate and
// IDPCertificateFingerprint apply instead if they are set. There is no endpoint that the answer is received at, so a
// Destination is refused unless it is the entity ID or the AcsURL of the service provider.
//
// If only the assertions are signed, nothing in the message authenticates the Response itself, including which query it
// answers. The caller must then have received it over a channel that authenticates the attribute authority, such as TLS to
// the Destination of the query (SAMLProf §6.4.2).
//
// Every assertion must be valid, or none is returned: issued recently by the identity provider, with Conditions that hold
// now and name the service provider as the audience, and with the NameID that was queried. SAMLCore §3.3.4 requires that
// to be identical, where an omitted Format is the unspecified one, and the omitted qualifiers of a persistent identifier
// are the two providers (§8.3.7). Unlike for single sign-on, no SubjectConfirmation is required and none is looked at or returned,
// as nobody presents the assertion, and the assertion isn't recorded in the ReplayStore, as an attribute authority may answer
// two queries with the same one.
func (sp *ServiceProvider) ParseXMLAttributeQueryResponse(soapResponseXML []byte, query *AttributeQuery, nameID NameID) (*AttributeQueryResult, error) {
	sp, err := sp.withCurrentIDPMetadata()
	if err != nil {
		return nil, responseFailure(ErrServerError, err)
	}

	if query == nil || query.ID == "" {
		return nil, responseFailure(ErrInResponseToMismatch, errors.New("there is no attribute query with an ID that the response could answer"))
	}

	signingCerts := func() ([]*x509.Certificate, error) { return sp.attributeAuthoritySigningCerts(query.Destination) }

	responseEl, err := parseSOAPResponse(soapResponseXML, "Response")
	if err != nil {
		return nil, err
	}

	receivedEl, requirement := responseEl, signatureRequired

	// SAMLCore §3.2.2: nothing in a response whose signature is invalid may be relied on.
	switch verifiedEl, err := sp.verifySignatureOfRole(receivedEl, signingCerts); err {
	case nil:
		responseEl, requirement = verifiedEl, signatureNotRequired
	case errSignatureElementNotPresent:
	default:
		return nil, err
	}

	var response Response
	if err := unmarshalElement(responseEl, &response); err != nil {
		return nil, responseFailure(ErrMalformedRequest, fmt.Errorf("cannot unmarshal response: %w", err))
	}

	now := sp.now()

	if err := sp.validateAttributeQueryResponse(&response, query.ID, now); err != nil {
		return nil, err
	}

	assertions, err := sp.openQueriedAssertions(responseEl, receivedEl, requirement, signingCerts)
	if err != nil {
		return nil, err
	}

	result := &AttributeQueryResult{Assertions: assertions}

	for i := range assertions {
		if err := sp.validateQueriedAssertion(&assertions[i], nameID, now); err != nil {
			return nil, err
		}

		for _, statement := range assertions[i].AttributeStatements {
			result.Attributes = append(result.Attributes, statement.Attributes...)
		}
	}

	return result, nil
}

// validateAttributeQueryResponse checks everything in the Response but its signature and its assertions.
func (sp *ServiceProvider) validateAttributeQueryResponse(response *Response, queryID string, now time.Time) error {
	if err := checkAnswerVersion("response", response.Version); err != nil {
		return err
	}

	if response.InResponseTo != queryID {
		return responseFailure(ErrInResponseToMismatch, fmt.Errorf("`InResponseTo` does not match the ID of the attribute query (expected %q)", queryID))
	}

	if err := sp.checkResponseInstant("response", response.IssueInstant.Time, now); err != nil {
		return err
	}

	// SAMLProf §6.4.2 requires the Issuer, and that its Format is that of an entity.
	if response.Issuer == nil || response.Issuer.Value != sp.IDPMetadata.EntityID {
		return responseFailure(ErrIssuerMismatch, fmt.Errorf("response Issuer does not match the IDP metadata (expected %q)", sp.IDPMetadata.EntityID))
	}

	if err := checkIssuerFormat("the response", response.Issuer); err != nil {
		return responseFailure(ErrIssuerMismatch, err)
	}

	// SAMLCore §3.2.2 has a Destination that isn't where the message was received be refused.
	if entityID := firstSet(sp.EntityID, sp.MetadataURL.String()); !slices.Contains([]string{"", entityID, sp.AcsURL.String()}, response.Destination) {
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
func (sp *ServiceProvider) openQueriedAssertions(responseEl, receivedEl *etree.Element, requirement signatureRequirement, signingCerts func() ([]*x509.Certificate, error)) ([]Assertion, error) {
	assertionEls, receivedEls, err := receivedChildren(responseEl, receivedEl, samlAssertionNS, "Assertion")
	if err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	var assertions []Assertion

	for _, el := range responseEl.ChildElements() {
		var received *etree.Element

		switch i := slices.Index(assertionEls, el); {
		case i >= 0:
			received = receivedEls[i]
		case el.Tag == "EncryptedAssertion" && el.NamespaceURI() == samlAssertionNS:
			if el, err = sp.decryptAssertion(el, requirement == signatureNotRequired); err != nil {
				return nil, err
			}

			received = el
		default:
			continue
		}

		assertion, err := sp.openQueriedAssertion(el, received, requirement, signingCerts)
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
func (sp *ServiceProvider) openQueriedAssertion(assertionEl, receivedEl *etree.Element, requirement signatureRequirement, signingCerts func() ([]*x509.Certificate, error)) (*Assertion, error) {
	assertionEl, err := sp.verifyAssertion(assertionEl, receivedEl, requirement, signingCerts)
	if err != nil {
		return nil, err
	}

	subjectEls, err := findChildren(assertionEl, samlAssertionNS, "Subject")
	if err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	for _, subjectEl := range subjectEls {
		confirmationEls, err := findChildren(subjectEl, samlAssertionNS, "SubjectConfirmation")
		if err != nil {
			return nil, responseFailure(ErrMalformedRequest, err)
		}

		for _, confirmationEl := range confirmationEls {
			subjectEl.RemoveChild(confirmationEl)
		}
	}

	return sp.openAssertion(assertionEl)
}

// validateQueriedAssertion checks that the assertion is about the principal that nameID identifies, and that it is valid
// now and for this service provider.
func (sp *ServiceProvider) validateQueriedAssertion(assertion *Assertion, nameID NameID, now time.Time) error {
	if err := checkAnswerVersion("assertion", assertion.Version); err != nil {
		return err
	}

	if err := sp.validateAssertionIssue(assertion, now); err != nil {
		return err
	}

	if assertion.Subject == nil || assertion.Subject.NameID == nil {
		return responseFailure(ErrInvalidResponse, errors.New("assertion Subject has no NameID"))
	}

	// The identifiers are not in the error, as a persistent one must not be logged (SAMLCore §8.3.7).
	if !sp.sameQueriedNameID(nameID, *assertion.Subject.NameID) {
		return responseFailure(ErrInvalidResponse, errors.New("assertion Subject is not the NameID of the attribute query"))
	}

	return sp.validateConditions(assertion, now)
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
func (sp *ServiceProvider) sameQueriedNameID(queried, asserted NameID) bool {
	queried, asserted = sp.withPersistentQualifiers(queried), sp.withPersistentQualifiers(asserted)

	if isUnspecifiedNameIDFormat(queried.Format) && isUnspecifiedNameIDFormat(asserted.Format) {
		queried.Format, asserted.Format = "", ""
	}

	return queried == asserted
}

// withPersistentQualifiers returns nameID with the qualifiers that a persistent identifier between the identity provider
// and this service provider may omit (SAMLCore §8.3.7). Those of another format have no such default.
func (sp *ServiceProvider) withPersistentQualifiers(nameID NameID) NameID {
	if nameID.Format == string(PersistentNameIDFormat) {
		nameID.NameQualifier = firstSet(nameID.NameQualifier, sp.IDPMetadata.EntityID)
		nameID.SPNameQualifier = firstSet(nameID.SPNameQualifier, firstSet(sp.EntityID, sp.MetadataURL.String()))
	}

	return nameID
}

// attributeAuthority returns the first AttributeAuthorityDescriptor in IDPMetadata with an AttributeService on the SOAP
// binding, and the location of that. If location isn't empty, it must be the one of the AttributeService.
func (sp *ServiceProvider) attributeAuthority(location string) (*AttributeAuthorityDescriptor, string, error) {
	for i := range sp.IDPMetadata.AttributeAuthorityDescriptors {
		descriptor := &sp.IDPMetadata.AttributeAuthorityDescriptors[i]

		for _, service := range descriptor.AttributeServices {
			if service.Binding == SOAPBinding && (location == "" || service.Location == location) {
				return descriptor, service.Location, nil
			}
		}
	}

	return nil, "", responseFailure(ErrAttributeQuery, errNoIDPEndpoint("AttributeService", SOAPBinding))
}

// attributeAuthoritySigningCerts returns the certificates that the attribute authority at location signs with. The
// metadata may have changed since the query was made, and may then list another one first.
func (sp *ServiceProvider) attributeAuthoritySigningCerts(location string) ([]*x509.Certificate, error) {
	authority, _, err := sp.attributeAuthority(location)
	if err != nil {
		return nil, err
	}

	certs, err := signingCertsOf(authority.KeyDescriptors)
	if err == nil && len(certs) == 0 {
		err = errors.New("cannot find any signing certificate in the AttributeAuthorityDescriptor")
	}

	return certs, err
}
