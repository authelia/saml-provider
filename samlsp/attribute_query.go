// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"errors"
	"fmt"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// AttributeQueryResult is the answer of an attribute authority to an AttributeQuery. It describes the principal that
// the query named, and says nothing of whether they are present or logged in, so it must never be used to start a
// session.
type AttributeQueryResult struct {
	// Assertions are those of the answer, decrypted. There is none if the attribute authority had nothing to state
	// about the principal, which it may not tell apart from a principal that it doesn't know (SAMLCore §3.3.4). Their
	// SubjectConfirmations are left out, as nothing has checked them. What is in one with a OneTimeUse condition must
	// not be kept for later (SAMLCore §2.5.1.5).
	Assertions []saml.Assertion

	// Attributes are those of every assertion, in the order of the answer.
	Attributes []saml.Attribute
}

// QueryAttributes asks the attribute authority of the identity provider for the attributes of a principal, outside of
// single sign-on (SAMLProf §6), and returns its answer. It sends what MakeAttributeQuery returns on the SOAP binding
// with HTTPClient, and validates the answer as ParseXMLAttributeQueryResponse does.
//
// An error matches ErrAttributeQuery if there is no endpoint to ask or it did not answer, and otherwise one that
// InvalidResponseError describes. Its text is not for the user agent.
func (sp *Provider) QueryAttributes(ctx context.Context, nameID saml.NameID, attributes ...saml.Attribute) (*AttributeQueryResult, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	query, err := sp.MakeAttributeQuery(ctx, nameID, attributes...)
	if err != nil {
		return nil, err
	}

	response, err := sp.sendQuery(ctx, attributeQueryKind, query.Destination, query.SoapRequest())
	if err != nil {
		return nil, err
	}

	return sp.ParseXMLAttributeQueryResponse(ctx, response, query, nameID)
}

// MakeAttributeQuery produces a new AttributeQuery object for the AttributeService on the SOAP binding that the
// metadata of the identity provider has (SAMLMeta §2.4.7), whose location is the Destination. QueryAttributes sends it
// too.
//
// The nameID must be the one of the assertion that the principal logged in with, with all of its attributes. One of the
// persistent format is sent with both of its qualifiers, which are the two providers if it has none, as only the issuer
// of the identifier may leave out the NameQualifier (SAMLCore §8.3.7). With EncryptNameID it is sent as an EncryptedID,
// encrypted to the key of the attribute authority.
//
// The attributes are those to return, and for one with Values only those values. None asks for all that the identity
// provider releases. Each must have a Name, and may be given only once (SAMLCore §3.3.2.3).
//
// It is signed if the service provider has a Key, with SignatureMethod or the default for the key. Without a Key,
// HTTPClient must authenticate the service provider, such as with a TLS client certificate (SAMLProf §6.4.1). The
// endpoint must be https, or http on a loopback host, unless AllowInsecureQuery is set.
func (sp *Provider) MakeAttributeQuery(ctx context.Context, nameID saml.NameID, attributes ...saml.Attribute) (*saml.AttributeQuery, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	if nameID.Value == "" {
		return nil, errors.New("cannot make an AttributeQuery: the NameID is empty")
	}

	if err = samlcore.CheckQueriedAttributes(attributes); err != nil {
		return nil, fmt.Errorf("cannot make an AttributeQuery: %w", &responseError{status: saml.ToStatusError(err)})
	}

	authority, location, err := sp.queryDestination(ctx, attributeQueryKind)
	if err != nil {
		return nil, err
	}

	// SAMLCore §6.2: the NameID is encrypted first, and the signature then covers the EncryptedID.
	subject, err := sp.newQuerySubject(ctx, nameID, authority)
	if err != nil {
		return nil, err
	}

	query := &saml.AttributeQuery{
		RequestAbstractType: sp.newQueryHeader(ctx, location),
		Subject:             subject,
		Attributes:          attributes,
	}

	if err := sp.signNewQuery(ctx, query); err != nil {
		return nil, err
	}

	return query, nil
}

// SignAttributeQuery adds the `Signature` element to the `AttributeQuery`, in place of any that it has. It signs with
// SignatureMethod, or the default for the type of Key if that is empty.
func (sp *Provider) SignAttributeQuery(ctx context.Context, query *saml.AttributeQuery) error {
	return sp.signQuery(ctx, query)
}

// ParseXMLAttributeQueryResponse validates soapResponseXML, the SOAP envelope that an attribute authority answered
// query with, for a caller that sends it themselves. The query is what MakeAttributeQuery returned, and nameID what it
// was given, as a query with an EncryptedID doesn't have it.
//
// The answer must be a Response to that query, issued recently by the identity provider (SAMLProf §6.4.2) with a status
// of success. It must be signed, or else have at least one assertion and each of them signed, and every signature that
// it has must be valid. The signature is by a signing key of the AttributeAuthorityDescriptor that the query was sent
// to, which are the keys of that role (SAMLMeta §2.4.1), and never by one that only another role has. IDPCertificate
// and IDPCertificateFingerprint apply instead if they are set. There is no endpoint that the answer is received at, so
// a Destination is refused unless it is the entity ID or the AcsURL of the service provider.
//
// If only the assertions are signed, nothing in the message authenticates the Response itself, including which query it
// answers. The caller must then have received it over a channel that authenticates the attribute authority, such as TLS
// to the Destination of the query (SAMLProf §6.4.2). Such a Response may have no more than 32 assertions.
//
// Every assertion must be valid, or none is returned: issued recently by the identity provider, with Conditions that
// hold now and name the service provider as the audience, and with the NameID that was queried. SAMLCore §3.3.4
// requires that to be identical, where an omitted Format is the unspecified one, and the omitted qualifiers of a
// persistent identifier are the two providers (§8.3.7). Unlike for single sign-on, no SubjectConfirmation is required
// and none is looked at or returned, as nobody presents the assertion, and the assertion isn't recorded in the
// ReplayStore, as an attribute authority may answer two queries with the same one. One with a OneTimeUse condition is,
// and is refused with ErrReplayed if it was accepted before, for a query or for single sign-on (SAMLCore §2.5.1.5).
func (sp *Provider) ParseXMLAttributeQueryResponse(ctx context.Context, soapResponseXML []byte, query *saml.AttributeQuery, nameID saml.NameID) (*AttributeQueryResult, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, responseFailure(saml.ErrServerError, err)
	}

	var id, destination string
	if query != nil {
		id, destination = query.ID, query.Destination
	}

	assertions, now, err := sp.parseQueryResponse(ctx, attributeQueryKind, soapResponseXML, id, destination, maxUnsignedQueryAssertions)
	if err != nil {
		return nil, err
	}

	result := &AttributeQueryResult{Assertions: assertions}

	for i := range assertions {
		if err := sp.validateQueriedAssertion(ctx, attributeQueryKind, &assertions[i], nameID, now); err != nil {
			return nil, err
		}

		for _, statement := range assertions[i].AttributeStatements {
			result.Attributes = append(result.Attributes, statement.Attributes...)
		}
	}

	if err := sp.checkOneTimeUse(ctx, assertions, now); err != nil {
		return nil, err
	}

	return result, nil
}
