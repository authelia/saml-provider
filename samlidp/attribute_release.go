// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"fmt"
	"strings"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// bundleAttribute returns an entry of an attribute bundle.
func bundleAttribute(friendlyName, name string) saml.Attribute {
	return saml.Attribute{FriendlyName: friendlyName, Name: name, NameFormat: saml.AttributeNameFormatURI}
}

// ResearchAndScholarshipAttributes returns the attribute bundle of the REFEDS Research and Scholarship entity
// category, version 1.3, for DefaultAttributeReleasePolicy.EntityCategoryAttributes under
// EntityCategoryResearchAndScholarship. The bundle is a shared user identifier, which is eduPersonPrincipalName,
// with eduPersonTargetedID where the eduPersonPrincipalName may be given to another principal later, the name of
// the person, which is displayName and givenName with sn, the email address, which is mail, and the affiliation,
// which is eduPersonScopedAffiliation and is optional for the identity provider.
//
// A session with no EduPersonPrincipalName is stated with its UserEmail as the eduPersonPrincipalName, so set it
// if email addresses are ever given to another principal.
func ResearchAndScholarshipAttributes() []saml.Attribute {
	return []saml.Attribute{
		bundleAttribute("eduPersonPrincipalName", saml.EduPersonPrincipalNameAttributeName),
		bundleAttribute("eduPersonTargetedID", saml.EduPersonTargetedIDAttributeName),
		bundleAttribute("mail", saml.MailAttributeName),
		bundleAttribute("displayName", saml.DisplayNameAttributeName),
		bundleAttribute("givenName", saml.GivenNameAttributeName),
		bundleAttribute("sn", saml.SurnameAttributeName),
		bundleAttribute("eduPersonScopedAffiliation", saml.EduPersonScopedAffiliationAttributeName),
	}
}

// PersonalizedAccessAttributes returns the attribute bundle of the REFEDS Personalized Access entity category,
// version 2, for DefaultAttributeReleasePolicy.EntityCategoryAttributes under EntityCategoryPersonalized: the
// subject-id, the name of the person as displayName, givenName and sn, mail, eduPersonScopedAffiliation,
// eduPersonAssurance and schacHomeOrganization.
func PersonalizedAccessAttributes() []saml.Attribute {
	return []saml.Attribute{
		bundleAttribute("subject-id", saml.SubjectIDAttributeName),
		bundleAttribute("displayName", saml.DisplayNameAttributeName),
		bundleAttribute("givenName", saml.GivenNameAttributeName),
		bundleAttribute("sn", saml.SurnameAttributeName),
		bundleAttribute("mail", saml.MailAttributeName),
		bundleAttribute("eduPersonScopedAffiliation", saml.EduPersonScopedAffiliationAttributeName),
		bundleAttribute("eduPersonAssurance", saml.EduPersonAssuranceAttributeName),
		bundleAttribute("schacHomeOrganization", saml.SchacHomeOrganizationAttributeName),
	}
}

// PseudonymousAccessAttributes returns the attribute bundle of the REFEDS Pseudonymous Access entity category,
// version 2, for DefaultAttributeReleasePolicy.EntityCategoryAttributes under EntityCategoryPseudonymous: the
// pairwise-id, eduPersonScopedAffiliation, eduPersonAssurance and schacHomeOrganization.
func PseudonymousAccessAttributes() []saml.Attribute {
	return []saml.Attribute{
		bundleAttribute("pairwise-id", saml.PairwiseIDAttributeName),
		bundleAttribute("eduPersonScopedAffiliation", saml.EduPersonScopedAffiliationAttributeName),
		bundleAttribute("eduPersonAssurance", saml.EduPersonAssuranceAttributeName),
		bundleAttribute("schacHomeOrganization", saml.SchacHomeOrganizationAttributeName),
	}
}

// AnonymousAccessAttributes returns the attribute bundle of the REFEDS Anonymous Access entity category, version
// 2, for DefaultAttributeReleasePolicy.EntityCategoryAttributes under EntityCategoryAnonymous:
// eduPersonScopedAffiliation and schacHomeOrganization, and nothing that identifies the principal.
func AnonymousAccessAttributes() []saml.Attribute {
	return []saml.Attribute{
		bundleAttribute("eduPersonScopedAffiliation", saml.EduPersonScopedAffiliationAttributeName),
		bundleAttribute("schacHomeOrganization", saml.SchacHomeOrganizationAttributeName),
	}
}

// DefaultAttributeReleasePolicy releases the attributes that the metadata of the service provider asks for. Its
// zero value, which is used if no AttributeReleasePolicy is specified, releases:
//
//   - the attributes that the service provider requests in the RequestedAttribute elements of its
//     AttributeConsumingService, which is the Ceiling of the AttributeReleaseRequest: the one
//     AuthnRequest.AttributeConsumingService selects for single sign-on, and the default one for an
//     AttributeQuery;
//   - the subject identifier that the service provider requires with the subject-id:req entity attribute, see
//     below.
//
// To a service provider with neither, no attributes are released, and the assertion only identifies the
// principal by its NameID.
//
// A candidate is released if a RequestedAttribute has the same Name and a compatible NameFormat. The Name must be
// identical, as SAMLCore §1.3.1 requires an exact binary comparison. FriendlyName is not used unless MatchFriendlyName
// is set, because SAMLCore §2.7.3.1 says it "MUST NOT be used as a basis for formally identifying SAML attributes". A
// missing NameFormat is urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified, as SAMLCore §2.7.3.1 and errata E89
// say, and the unspecified format is compatible with any other, since it leaves the interpretation of the name to the
// implementation (SAMLCore §8.2.1).
//
// If the matching RequestedAttribute elements list values, only those values of the candidate are
// released, as SAMLMeta §2.4.4.2 says that only matching values are relevant to the service, and the
// candidate is withheld if it has none of them. Values are compared exactly, and a NameID value by its
// content and qualifiers.
//
// # Subject identifier requirement
//
// A service provider whose metadata has the entity attribute urn:oasis:names:tc:SAML:profiles:subject-id:req
// (EntityDescriptor.SubjectIDRequirement) is released the subject identifier attribute that it requires, whether
// or not it has an AttributeConsumingService (SAML2Int SDP-IDP15): the subject-id, the pairwise-id, for "any" the
// pairwise-id if the identity provider has one for the principal and otherwise the subject-id, and for "none"
// neither. The pairwise-id is preferred because service providers can't use it to correlate a principal. The
// requirement alone decides which of the two attributes is released: the other is withheld even from a service
// provider that requests it by name or is in an entity category whose attributes hold it. A service provider
// that doesn't signal a requirement, or doesn't signal one value that the profile defines, receives the two
// attributes as any other, which is only if it requests them or a category releases them.
//
// The attributes that an AttributeQuery names only narrow all of this further, so that a query is never answered
// with an attribute or a value that single sign-on would not state.
type DefaultAttributeReleasePolicy struct {
	// EntityCategoryAttributes holds, for each entity category that attributes are released by, the attributes
	// that a service provider in the category receives, with those that it requests. The key is a value of the
	// entity attribute http://macedir.org/entity-category of the metadata of the service provider, such as
	// EntityCategoryResearchAndScholarship, whose attributes ResearchAndScholarshipAttributes returns, see
	// also PersonalizedAccessAttributes, PseudonymousAccessAttributes and AnonymousAccessAttributes. An entry
	// releases a candidate as a RequestedAttribute does: by its Name and a compatible NameFormat, and only the
	// values that it lists if it lists any. A service provider in several of the categories receives the
	// attributes of each.
	//
	// No category releases anything unless it is listed, because a category is only worth what the source of the
	// metadata is: the registrar of a federation vouches for the categories in an aggregate that it signs, while
	// a service provider that supplies its own metadata can claim any. List a category only if every service
	// provider gets its metadata from a source that is trusted to assign the category, or set
	// EntityCategoryTrust.
	//
	// ASVS v5.0.0-8.2.3: access to a field must be explicitly permitted; no entity category releases anything unless it
	// is listed here.
	EntityCategoryAttributes map[string][]saml.Attribute

	// EntityCategoryTrust reports whether the entity categories in the metadata of serviceProvider were assigned
	// by a source that is trusted to, for an identity provider that has service providers of a federation and
	// others. A service provider it returns false for is released nothing by a category. If it is nil the
	// categories of every service provider are trusted. The subject identifier requirement and the requested
	// attributes are the service provider's own to state and are not subject to it.
	EntityCategoryTrust func(serviceProvider *saml.EntityDescriptor) bool

	// MatchFriendlyName has a RequestedAttribute that has no Name release the candidates with its FriendlyName,
	// compared exactly, whatever the NameFormat. SAMLCore §2.7.3.1 requires the Name, so by default such a
	// RequestedAttribute asks for nothing. It is for Keycloak as a service provider, whose metadata has no Name for an
	// attribute that is only mapped by its Friendly Name. One that has a Name still only matches by that.
	//
	// SAMLCore §2.7.3.1 also says that a FriendlyName must not identify an attribute, as two may have the same. A
	// service provider is then released both, so don't give a FriendlyName in Session.CustomAttributes that another
	// attribute has. Only the candidates with the FriendlyName are released, and not another that has the Name of one
	// of them.
	MatchFriendlyName bool

	// EnforceIsRequired refuses a request unless every RequestedAttribute of the AttributeConsumingService that
	// is marked isRequired is released, with at least one of the values it lists if it lists any. The error
	// wraps ErrRequiredAttributeUnavailable. By default isRequired is not acted on, and the service provider
	// receives an assertion without what the principal lacks, because metadata often marks attributes as
	// required that the service works without. An AttributeQuery is refused when single sign-on would be,
	// whichever attributes it names.
	EnforceIsRequired bool

	// EnforceSubjectIDRequirement refuses a request from a service provider that requires a subject identifier
	// which can't be stated: there is no Session.SubjectID, or no PairwiseIDProvider with a pairwise-id for the
	// principal. The error wraps ErrRequiredAttributeUnavailable. By default the assertion is made without the
	// identifier, and that is reported to the Observer. SAML2Int SDP-IDP16 allows either.
	EnforceSubjectIDRequirement bool
}

// ReleaseAttributes implements AttributeReleasePolicy.
//
// ASVS v5.0.0-8.2.3, v5.0.0-14.2.6, v5.0.0-15.3.1: only the fields that a consumer may have and needs may be returned;
// an attribute is withheld unless the metadata requests it or a listed category releases it.
func (p DefaultAttributeReleasePolicy) ReleaseAttributes(ctx context.Context, req AttributeReleaseRequest, _ *saml.Session, candidates []saml.Attribute) ([]saml.Attribute, error) {
	requested := requestedAttributes(req.Ceiling)
	categories := p.entityCategoryAttributes(req)
	requirement := req.ServiceProviderMetadata.SubjectIDRequirement()
	identifier := requiredSubjectIdentifier(requirement, candidates)
	stated := false

	var released []saml.Attribute

	for _, candidate := range candidates {
		if requirement != saml.SubjectIDRequirementUnspecified && isSubjectIdentifierAttribute(candidate) {
			// The requirement decides, whatever is requested, and the identifier is stated once.
			if candidate.Name == identifier && !stated {
				released = append(released, candidate)
				stated = true
			}

			continue
		}

		if attribute, ok := narrowAttribute(p.wantedAttributes(requested, categories, candidate), candidate); ok {
			released = append(released, attribute)
		}
	}

	if requirement != saml.SubjectIDRequirementUnspecified && requirement != saml.SubjectIDRequirementNone && identifier == "" {
		if p.EnforceSubjectIDRequirement {
			return nil, requiredAttributeUnavailable(fmt.Sprintf("the subject identifier that subject-id:req requires (%s)", requirement))
		}

		observeRelease(ctx, req, saml.ErrRequiredAttributeUnavailable.WithDebugf("the service provider requires a subject identifier (%s) that can't be stated, which is left out", requirement))
	}

	if p.EnforceIsRequired {
		if missing := p.missingRequiredAttributes(requested, released); len(missing) != 0 {
			return nil, requiredAttributeUnavailable(strings.Join(missing, ", "))
		}
	}

	// ASVS v5.0.0-14.2.6: only the data that is needed may be returned; a query gets no more than the attributes and
	// values that it names.
	return narrowToQueriedAttributes(req.Requested, released), nil
}

// requestedAttributes returns the RequestedAttributes of service, which may be nil.
func requestedAttributes(service *saml.AttributeConsumingService) []saml.RequestedAttribute {
	if service == nil {
		return nil
	}

	return service.RequestedAttributes
}

// selector returns the attribute that requested asks for, to match candidate against. With MatchFriendlyName one that
// has no Name has the Name and NameFormat of candidate if that has its FriendlyName, so it matches no other candidate,
// whatever its Name.
func (p DefaultAttributeReleasePolicy) selector(requested saml.RequestedAttribute, candidate saml.Attribute) saml.Attribute {
	selector := requested.Attribute

	if p.MatchFriendlyName && selector.Name == "" && selector.FriendlyName != "" && selector.FriendlyName == candidate.FriendlyName {
		selector.Name, selector.NameFormat = candidate.Name, candidate.NameFormat
	}

	return selector
}

// wantedAttributes returns what candidate is matched against: the selector of each of requested for it, and
// categories. A selector without a Name asks for nothing, so that it doesn't match a candidate that has none.
func (p DefaultAttributeReleasePolicy) wantedAttributes(requested []saml.RequestedAttribute, categories []saml.Attribute, candidate saml.Attribute) []saml.Attribute {
	wanted := make([]saml.Attribute, 0, len(requested)+len(categories))
	for _, attribute := range requested {
		if selector := p.selector(attribute, candidate); selector.Name != "" {
			wanted = append(wanted, selector)
		}
	}

	return append(wanted, categories...)
}

// entityCategoryAttributes returns the attributes of each of the entity categories of the service provider of req that
// attributes are released by.
func (p DefaultAttributeReleasePolicy) entityCategoryAttributes(req AttributeReleaseRequest) []saml.Attribute {
	if len(p.EntityCategoryAttributes) == 0 {
		return nil
	}

	categories := req.ServiceProviderMetadata.EntityCategories()
	if len(categories) == 0 || (p.EntityCategoryTrust != nil && !p.EntityCategoryTrust(req.ServiceProviderMetadata)) {
		return nil
	}

	var wanted []saml.Attribute

	for _, category := range categories {
		wanted = append(wanted, p.EntityCategoryAttributes[category]...)
	}

	return wanted
}

// isSubjectIdentifierAttribute reports whether attribute is the subject-id or the pairwise-id of the SAML V2.0
// Subject Identifier Attributes Profile, and not an attribute with the name of one in another NameFormat.
func isSubjectIdentifierAttribute(attribute saml.Attribute) bool {
	if attribute.Name != saml.SubjectIDAttributeName && attribute.Name != saml.PairwiseIDAttributeName {
		return false
	}

	return compatibleAttrNameFormats(attribute.NameFormat, saml.AttributeNameFormatURI)
}

// requiredSubjectIdentifier returns the name of the subject identifier attribute among candidates that meets
// requirement, or "" if none does. If both do it is the pairwise-id.
func requiredSubjectIdentifier(requirement saml.SubjectIDRequirement, candidates []saml.Attribute) string {
	for _, name := range []string{saml.PairwiseIDAttributeName, saml.SubjectIDAttributeName} {
		if !requirement.Requests(name) {
			continue
		}

		for _, candidate := range candidates {
			if candidate.Name == name && isSubjectIdentifierAttribute(candidate) {
				return name
			}
		}
	}

	return ""
}

// missingRequiredAttributes returns the quoted Name of each of requested that is marked isRequired and that
// released has no part of.
func (p DefaultAttributeReleasePolicy) missingRequiredAttributes(requested []saml.RequestedAttribute, released []saml.Attribute) []string {
	var missing []string

	for _, r := range requested {
		if r.IsRequired == nil || !*r.IsRequired {
			continue
		}

		found := false

		for _, attribute := range released {
			if _, found = narrowAttribute([]saml.Attribute{p.selector(r, attribute)}, attribute); found {
				break
			}
		}

		if !found {
			missing = append(missing, fmt.Sprintf("%q", samlcore.FirstSet(r.Name, r.FriendlyName)))
		}
	}

	return missing
}

// requiredAttributeUnavailable returns the error for a request that is refused because what names can't be
// released. It holds no value of an attribute.
func requiredAttributeUnavailable(what string) error {
	return saml.ErrRequiredAttributeUnavailable.WithDebug(what)
}

// observeRelease reports err as an EventAttributeRelease with a warning, to the Observer of the identity provider
// that req is served by, or to the default one if it has none.
func observeRelease(ctx context.Context, req AttributeReleaseRequest, err *saml.StatusError) {
	switch {
	case req.AuthnRequest != nil && req.AuthnRequest.IDP != nil:
		req.AuthnRequest.warn(saml.EventAttributeRelease, err)
	case req.Query != nil && req.Query.IDP != nil:
		req.Query.IDP.observe(req.Query.HTTPRequest, req.Query.state().Warning(saml.EventAttributeRelease, err))
	default:
		samlcore.Observe(ctx, nil, nil, samlcore.RequestState{}.Warning(saml.EventAttributeRelease, err))
	}
}
