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
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

// AssertionIDRequestResult is the answer of the identity provider to an AssertionIDRequest: the assertions that it
// returned by their IDs (SAMLCore §3.3.1). Nobody presented them, so they say nothing of whether their principal is
// present now, and must never be used to start a session.
//
// ASVS v5.0.0-9.2.2: an assertion that wasn't presented by a user isn't returned as a VerifiedAssertion, so it can't be
// used to log one in.
type AssertionIDRequestResult struct {
	// Assertions are those of the answer, decrypted, in its order. An ID that the identity provider doesn't know, or
	// doesn't return to this service provider, has none (SAMLCore §3.3.4). Their SubjectConfirmations are left out, as
	// nothing has checked them.
	Assertions []saml.Assertion
}

// RequestAssertions asks the identity provider for the assertions with the given IDs (SAMLCore §3.3.1), outside of
// single sign-on (SAMLProf §6), and returns its answer. It sends what MakeAssertionIDRequest returns on the SOAP
// binding with HTTPClient, and validates the answer as ParseXMLAssertionIDRequestResponse does.
//
// An error matches ErrAssertionIDRequest if there is no endpoint to ask or it did not answer, and otherwise one that
// InvalidResponseError describes. Its text is not for the user agent.
func (sp *Provider) RequestAssertions(ctx context.Context, ids ...string) (*AssertionIDRequestResult, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	request, err := sp.MakeAssertionIDRequest(ctx, ids...)
	if err != nil {
		return nil, err
	}

	response, err := sp.sendQuery(ctx, assertionIDRequestKind, request.Destination, request.SoapRequest())
	if err != nil {
		return nil, err
	}

	return sp.ParseXMLAssertionIDRequestResponse(ctx, response, request)
}

// MakeAssertionIDRequest produces a new AssertionIDRequest object for the assertions with the given IDs, of which there
// must be at least one (SAMLCore §3.3.1), each an NCName (§2.3.1) and given once. RequestAssertions sends it too.
//
// It is for the first AssertionIDRequestService on the SOAP binding that the metadata of the identity provider has, in
// its IDPSSODescriptor (SAMLMeta §2.4.3), or else in an AuthnAuthorityDescriptor (§2.4.5) or an
// AttributeAuthorityDescriptor (§2.4.7), and whose location is the Destination. One on the URI binding is not used
// (SAMLBind §3.7). It is signed, and must be sent to an endpoint, as for MakeAttributeQuery.
func (sp *Provider) MakeAssertionIDRequest(ctx context.Context, ids ...string) (*saml.AssertionIDRequest, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	if len(ids) == 0 {
		return nil, errors.New("cannot make an AssertionIDRequest: there is no assertion ID")
	}

	refs := make([]saml.AssertionIDRef, 0, len(ids))

	for _, id := range ids {
		// ASVS v5.0.0-2.2.1: the ID is checked against the structure that the schema gives it.
		if !xmlutil.IsNCName(id) {
			return nil, fmt.Errorf("cannot make an AssertionIDRequest: the assertion ID %q is not an NCName", id)
		}

		refs = append(refs, saml.AssertionIDRef{Value: id})
	}

	if id, ok := duplicateID(ids); ok {
		return nil, fmt.Errorf("cannot make an AssertionIDRequest: the assertion ID %q is given twice", id)
	}

	_, location, err := sp.queryDestination(ctx, assertionIDRequestKind)
	if err != nil {
		return nil, err
	}

	request := &saml.AssertionIDRequest{
		RequestAbstractType: sp.newQueryHeader(ctx, location),
		AssertionIDRefs:     refs,
	}

	if err := sp.signNewQuery(ctx, request); err != nil {
		return nil, err
	}

	return request, nil
}

// SignAssertionIDRequest adds the `Signature` element to the `AssertionIDRequest`, in place of any that it has. It
// signs with SignatureMethod, or the default for the type of Key if that is empty.
func (sp *Provider) SignAssertionIDRequest(ctx context.Context, request *saml.AssertionIDRequest) error {
	return sp.signQuery(ctx, request)
}

// ParseXMLAssertionIDRequestResponse validates soapResponseXML, the SOAP envelope that the identity provider answered
// request with, for a caller that sends it themselves. The request is what MakeAssertionIDRequest returned.
//
// The Response is validated as ParseXMLAttributeQueryResponse describes, with the keys of the role whose
// AssertionIDRequestService the request was sent to (SAMLMeta §2.4.1). That role must then have signed each assertion
// that the Response doesn't cover with its signature, also one of single sign-on.
//
// Every assertion must be valid, or none is returned: one that the request asked for by its ID, and only once, issued
// by the identity provider, with Conditions that hold now and name the service provider as the audience. Its subject is
// whoever it is about, as the request names none. Unlike the answer to a query, an assertion is returned as it was
// issued, so it is not refused for being old: its IssueInstant must only not be in the future, and its Conditions limit
// how long it may be used. No SubjectConfirmation is looked at or returned, as nobody presents the assertion, and the
// assertion isn't recorded in the ReplayStore, as it may be one that single sign-on has already consumed.
func (sp *Provider) ParseXMLAssertionIDRequestResponse(ctx context.Context, soapResponseXML []byte, request *saml.AssertionIDRequest) (*AssertionIDRequestResult, error) {
	sp, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, responseFailure(saml.ErrServerError, err)
	}

	var (
		id, destination string
		requested       []string
	)

	if request != nil {
		id, destination = request.ID, request.Destination

		for _, ref := range request.AssertionIDRefs {
			// The value is an xs:NCName, whose whitespace collapses.
			requested = append(requested, strings.TrimSpace(ref.Value))
		}
	}

	assertions, now, err := sp.parseQueryResponse(ctx, assertionIDRequestKind, soapResponseXML, id, destination)
	if err != nil {
		return nil, err
	}

	slices.Sort(requested)

	returned := make([]string, 0, len(assertions))

	// SAMLCore §3.3.4 allows the assertions that the request references, and no other.
	for i := range assertions {
		// ASVS v5.0.0-9.2.2: only the assertions that were asked for are accepted.
		if _, found := slices.BinarySearch(requested, assertions[i].ID); !found {
			return nil, responseFailure(saml.ErrInvalidResponse, fmt.Errorf("the assertion %q was not requested", samlcore.UntrustedValue(assertions[i].ID)))
		}

		returned = append(returned, assertions[i].ID)
	}

	if id, ok := duplicateID(returned); ok {
		return nil, responseFailure(saml.ErrInvalidResponse, fmt.Errorf("the assertion %q is returned twice", samlcore.UntrustedValue(id)))
	}

	for i := range assertions {
		if err := sp.validateRequestedAssertion(ctx, &assertions[i], now); err != nil {
			return nil, err
		}
	}

	return &AssertionIDRequestResult{Assertions: assertions}, nil
}

// validateRequestedAssertion checks that the identity provider issued the assertion, and that it is valid now and for
// this service provider.
//
// ASVS v5.0.0-9.2.1, v5.0.0-9.2.3: the assertion must be valid now and be for this service provider.
func (sp *Provider) validateRequestedAssertion(ctx context.Context, assertion *saml.Assertion, now time.Time) error {
	if err := checkAnswerVersion("assertion", assertion.Version); err != nil {
		return err
	}

	if assertion.IssueInstant.IsZero() {
		return responseFailure(saml.ErrInvalidResponse, errors.New("the assertion has no IssueInstant"))
	}

	if sp.clockSkew(ctx).BeforeValidity(assertion.IssueInstant.Time, now) {
		return responseFailure(saml.ErrResponseNotYetValid, fmt.Errorf("assertion issued in the future at %s", assertion.IssueInstant.Time))
	}

	if err := sp.validateAssertionIssuer(ctx, assertion); err != nil {
		return err
	}

	return sp.validateConditions(ctx, assertion, now)
}

// duplicateID returns an ID that ids has more than once, sorting a copy of them so that a duplicate is next to its
// other, and reports whether there is one.
func duplicateID(ids []string) (string, bool) {
	sorted := slices.Sorted(slices.Values(ids))

	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			return sorted[i], true
		}
	}

	return "", false
}
