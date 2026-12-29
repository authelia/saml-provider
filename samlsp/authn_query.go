// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"authelia.com/provider/saml"
)

// AuthnQueryResult is the answer of an authentication authority to an AuthnQuery: what it states of the authentications
// of the principal that the query named, which have happened before (SAMLCore §3.3.2.2). It says nothing of whether the
// principal is present now, so it must never be used to start a session.
//
// ASVS v5.0.0-9.2.2: an assertion that wasn't presented by a user isn't returned as a VerifiedAssertion, so it can't be
// used to log one in.
type AuthnQueryResult struct {
	// Assertions are those of the answer, decrypted. There is none if the authentication authority had nothing to state
	// about the principal, which it may not tell apart from a principal that it doesn't know (SAMLCore §3.3.4). Their
	// SubjectConfirmations are left out, as nothing has checked them.
	Assertions []saml.Assertion

	// AuthnStatements are those of every assertion, in the order of the answer.
	AuthnStatements []saml.AuthnStatement
}

// QueryAuthentications asks the authentication authority of the identity provider which authentications of a principal
// it can state, outside of single sign-on (SAMLProf §6), and returns its answer. It sends what MakeAuthnQuery returns
// on the SOAP binding with HTTPClient, and validates the answer as ParseXMLAuthnQueryResponse does.
//
// An error matches ErrAuthnQuery if there is no endpoint to ask or it did not answer, and otherwise one that
// InvalidResponseError describes. Its text is not for the user agent.
func (sp *Provider) QueryAuthentications(ctx context.Context, nameID saml.NameID, sessionIndex string, requested *saml.RequestedAuthnContext) (*AuthnQueryResult, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	query, err := sp.MakeAuthnQuery(ctx, nameID, sessionIndex, requested)
	if err != nil {
		return nil, err
	}

	response, err := sp.sendQuery(ctx, authnQueryKind, query.Destination, query.SoapRequest())
	if err != nil {
		return nil, err
	}

	return sp.ParseXMLAuthnQueryResponse(ctx, response, query, nameID)
}

// MakeAuthnQuery produces a new AuthnQuery object for the AuthnQueryService on the SOAP binding that the metadata of
// the identity provider has, which only an AuthnAuthorityDescriptor lists (SAMLMeta §2.4.5), and whose location is the
// Destination. QueryAuthentications sends it too.
//
// The nameID is sent as MakeAttributeQuery sends it, encrypted to the key of the authentication authority with
// EncryptNameID. A sessionIndex that isn't empty asks only for the authentications of the session with that index, and
// requested, if it isn't nil, only for those whose context satisfies it (SAMLCore §3.3.2.2). It must list at least one
// AuthnContextClassRef or AuthnContextDeclRef, not both, and have a Comparison of SAMLCore §3.3.2.2.1, or none, which
// is exact. Its order means nothing for a query (errata E45). The query holds a copy of it.
//
// It is signed, and must be sent to an endpoint, as for MakeAttributeQuery.
func (sp *Provider) MakeAuthnQuery(ctx context.Context, nameID saml.NameID, sessionIndex string, requested *saml.RequestedAuthnContext) (*saml.AuthnQuery, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	if nameID.Value == "" {
		return nil, errors.New("cannot make an AuthnQuery: the NameID is empty")
	}

	if requested != nil {
		if err = checkQueriedAuthnContext(requested); err != nil {
			return nil, fmt.Errorf("cannot make an AuthnQuery: %w", err)
		}

		requested = &saml.RequestedAuthnContext{
			Comparison:            requested.Comparison,
			AuthnContextClassRefs: slices.Clone(requested.AuthnContextClassRefs),
			AuthnContextDeclRefs:  slices.Clone(requested.AuthnContextDeclRefs),
		}
	}

	authority, location, err := sp.queryDestination(ctx, authnQueryKind)
	if err != nil {
		return nil, err
	}

	// SAMLCore §6.2: the NameID is encrypted first, and the signature then covers the EncryptedID.
	subject, err := sp.newQuerySubject(ctx, nameID, authority)
	if err != nil {
		return nil, err
	}

	query := &saml.AuthnQuery{
		RequestAbstractType:   sp.newQueryHeader(ctx, location),
		Subject:               subject,
		SessionIndex:          sessionIndex,
		RequestedAuthnContext: requested,
	}

	if err := sp.signNewQuery(ctx, query); err != nil {
		return nil, err
	}

	return query, nil
}

// SignAuthnQuery adds the `Signature` element to the `AuthnQuery`, in place of any that it has. It signs with
// SignatureMethod, or the default for the type of Key if that is empty.
func (sp *Provider) SignAuthnQuery(ctx context.Context, query *saml.AuthnQuery) error {
	return sp.signQuery(ctx, query)
}

// ParseXMLAuthnQueryResponse validates soapResponseXML, the SOAP envelope that an authentication authority answered
// query with, for a caller that sends it themselves. The query is what MakeAuthnQuery returned, and nameID what it was
// given, as a query with an EncryptedID doesn't have it.
//
// The answer is validated as ParseXMLAttributeQueryResponse describes, with the keys of the AuthnAuthorityDescriptor
// that the query was sent to. Every assertion must also have an AuthnStatement, as the answer to an AuthnQuery consists
// of assertions that contain them (SAMLCore §3.3.2.2). If there is any, at least one of them must have the SessionIndex
// of the query, if it has one, and at least one must have an AuthnContext that satisfies its RequestedAuthnContext, if
// it has one with the exact comparison. Whether a context satisfies another comparison is for the authority to judge
// (SAMLCore §3.3.2.2.1), so that is not checked. The authority may also answer a context that it can't satisfy with a
// Responder status and NoAuthnContext, which is then the error (errata E65), rather than with no assertion.
func (sp *Provider) ParseXMLAuthnQueryResponse(ctx context.Context, soapResponseXML []byte, query *saml.AuthnQuery, nameID saml.NameID) (*AuthnQueryResult, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, responseFailure(saml.ErrServerError, err)
	}

	var id, destination string
	if query != nil {
		id, destination = query.ID, query.Destination
	}

	assertions, now, err := sp.parseQueryResponse(ctx, authnQueryKind, soapResponseXML, id, destination)
	if err != nil {
		return nil, err
	}

	result := &AuthnQueryResult{Assertions: assertions}

	for i := range assertions {
		if err := sp.validateQueriedAssertion(ctx, authnQueryKind, &assertions[i], nameID, now); err != nil {
			return nil, err
		}

		if len(assertions[i].AuthnStatements) == 0 {
			return nil, responseFailure(saml.ErrInvalidResponse, errors.New("an assertion in answer to the authentication query has no AuthnStatement"))
		}

		result.AuthnStatements = append(result.AuthnStatements, assertions[i].AuthnStatements...)
	}

	if len(result.AuthnStatements) != 0 {
		if err := checkQueriedAuthnStatements(query, result.AuthnStatements); err != nil {
			return nil, err
		}
	}

	return result, nil
}

// checkQueriedAuthnContext returns an error if requested is not a RequestedAuthnContext that SAMLCore §3.3.2.2.1
// allows: one with a set of either class or declaration references, each of which is an anyURI that isn't empty, and
// one of the comparisons it defines.
func checkQueriedAuthnContext(requested *saml.RequestedAuthnContext) error {
	switch requested.Comparison {
	case "", saml.AuthnContextComparisonExact, saml.AuthnContextComparisonMinimum, saml.AuthnContextComparisonMaximum, saml.AuthnContextComparisonBetter:
	default:
		return fmt.Errorf("the RequestedAuthnContext has the comparison %q, which SAMLCore §3.3.2.2.1 does not define", requested.Comparison)
	}

	references := requested.AuthnContextClassRefs

	switch {
	case len(requested.AuthnContextClassRefs) != 0 && len(requested.AuthnContextDeclRefs) != 0:
		return errors.New("the RequestedAuthnContext lists both an AuthnContextClassRef and an AuthnContextDeclRef")
	case len(requested.AuthnContextDeclRefs) != 0:
		references = requested.AuthnContextDeclRefs
	case len(references) == 0:
		return errors.New("the RequestedAuthnContext lists no AuthnContextClassRef or AuthnContextDeclRef")
	}

	if slices.ContainsFunc(references, func(reference string) bool { return strings.TrimSpace(reference) == "" }) {
		return errors.New("the RequestedAuthnContext lists an empty reference")
	}

	return nil
}

// checkQueriedAuthnStatements returns an error if the statements in answer to query don't meet its filters (SAMLCore
// §3.3.2.2): at least one of them must have its SessionIndex, and with the exact comparison, at least one must have an
// AuthnContext with one of the references of its RequestedAuthnContext.
//
// ASVS v5.0.0-6.8.4: the authentication that was asked about is verified in the answer, by its session and, with the
// exact comparison, its AuthnContext.
func checkQueriedAuthnStatements(query *saml.AuthnQuery, statements []saml.AuthnStatement) error {
	if query.SessionIndex != "" && !slices.ContainsFunc(statements, func(statement saml.AuthnStatement) bool {
		return statement.SessionIndex == query.SessionIndex
	}) {
		return responseFailure(saml.ErrInvalidResponse, errors.New("no AuthnStatement in answer to the authentication query has its SessionIndex"))
	}

	requested := query.RequestedAuthnContext
	if requested == nil || (requested.Comparison != "" && requested.Comparison != saml.AuthnContextComparisonExact) {
		return nil
	}

	references, reference := requested.AuthnContextClassRefs, func(context saml.AuthnContext) string {
		if context.AuthnContextClassRef == nil {
			return ""
		}

		return context.AuthnContextClassRef.Value
	}

	if len(requested.AuthnContextDeclRefs) != 0 {
		references, reference = requested.AuthnContextDeclRefs, func(context saml.AuthnContext) string {
			if context.AuthnContextDeclRef == nil {
				return ""
			}

			return context.AuthnContextDeclRef.Value
		}
	}

	// An anyURI collapses its whitespace.
	if !slices.ContainsFunc(statements, func(statement saml.AuthnStatement) bool {
		asserted := strings.TrimSpace(reference(statement.AuthnContext))

		return asserted != "" && slices.ContainsFunc(references, func(r string) bool { return strings.TrimSpace(r) == asserted })
	}) {
		return responseFailure(saml.ErrInvalidResponse, errors.New("no AuthnStatement in answer to the authentication query has an AuthnContext that it requested"))
	}

	return nil
}
