// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// NameIDRequest describes the NameID that a NameIDProvider is asked to issue.
type NameIDRequest struct {
	// IDP is the identity provider that the NameID is issued by, whose Store has what a provider records.
	IDP *Provider

	// samlsp.Provider is the metadata of the service provider the assertion is for.
	ServiceProvider *saml.EntityDescriptor

	// Format is the format of the NameID, which is resolved: never empty or the encrypted format, which asks
	// for an EncryptedID of a format that is resolved as if it were left open. It is the unspecified format of
	// SAMLCore §8.3.1, as UnspecifiedNameIDFormat, only when the format is left open, the Subject of the
	// request, the service provider or the session names it, and the NameIDProvider lists it.
	Format string

	// NameQualifier is the entity ID of the identity provider, which is the NameQualifier of the NameID
	// (SAMLCore §8.3.7).
	NameQualifier string

	// SPNameQualifier is the SP entity ID, or an affiliation that it is a member of which the
	// NameIDPolicy of the request named, as SAMLCore §3.4.1.1 allows.
	SPNameQualifier string

	// AllowCreate is the AllowCreate of the NameIDPolicy, which is false when it is absent.
	AllowCreate bool
}

// NameIDProvider is an interface used by Provider to issue the NameID of an assertion for a format that the
// NameIDPolicy of its request, the metadata of the service provider and the session resolve. The default implementation
// is DefaultNameIDProvider, which is used if no NameIDProvider is specified. PersistentNameIDProvider and
// ManagedPersistentNameIDProvider also issue persistent identifiers.
//
// Applications that issue persistent identifiers must refuse to create one when AllowCreate is
// false, as SAMLCore §3.4.1.1 requires, but may still return one that already exists. AllowCreate
// doesn't apply to transient identifiers. Queries by a transient NameID, from SAMLCore Part 3, need a
// provider which stores the values it issues.
//
// LogoutRequest.MatchesSession only finds Session.NameID by itself, when Session.NameIDFormat is set and the NameID was
// issued in that format. Single logout by any other NameID, such as a random transient one or one that names an
// affiliation, needs a SessionParticipantProvider, which records the NameID asserted to each service provider.
type NameIDProvider interface {
	// NameIDFormats returns the formats the provider can issue, in order of preference. They're
	// advertised in the metadata of the identity provider.
	NameIDFormats(ctx context.Context) []string

	// NameID must return ErrInvalidNameIDPolicy (wrapped or not) before creating anything when it
	// can't issue req.Format, because resolution may try other formats after it. The NameID should
	// carry req.Format and req.SPNameQualifier. Any of Format, SPNameQualifier and NameQualifier left
	// empty is filled in with req.Format, req.SPNameQualifier and the entity ID of the identity
	// provider, on a copy.
	NameID(ctx context.Context, r *http.Request, req NameIDRequest, session *saml.Session) (*saml.NameID, error)
}

// DefaultNameIDProvider issues the NameID of the session when the requested format is the NameIDFormat
// of the session, and a random transient NameID, which it doesn't store, for the transient format. It
// refuses any other format. It doesn't check AllowCreate, because it creates no persistent identifiers.
//
// The unspecified format of SAMLCore §8.3.1, whose content is left to the implementation, is issued from the
// session like any other when the session has it, also when it is written as the 2.0 URI that SAMLCore §3.4.1.1
// gave before errata E84. It is only asked for when it is listed in Formats.
//
// It never issues the persistent format, even when the session has it, as a persistent NameID must be an opaque
// pseudonym of the principal for one service provider or affiliation, which it can't derive (SAMLCore §8.3.7):
// PersistentNameIDProvider and ManagedPersistentNameIDProvider issue them, and use this provider for the other formats.
// A transient NameID is always random, rather than the NameID of a transient session, which would be the same for every
// service provider (SAMLCore §8.3.8).
//
// The identity provider asserts a transient NameID again to a service provider that already received
// one in the session, if there is a SessionParticipantProvider, so a random value is
// usually issued once for each service provider in a session. It is recorded only when the response is
// sent, so concurrent first requests to a service provider may each issue their own, which are each
// recorded and each sent a LogoutRequest.
type DefaultNameIDProvider struct {
	// Formats are the formats advertised in metadata, and that are offered to a service provider
	// whose request leaves the format open. Defaults to transient.
	Formats []string
}

// NameIDFormats implements NameIDProvider.
func (p DefaultNameIDProvider) NameIDFormats(_ context.Context) []string {
	if len(p.Formats) == 0 {
		return []string{string(saml.TransientNameIDFormat)}
	}

	return p.Formats
}

// NameID implements NameIDProvider. The qualifiers are left empty, and are set when the NameID is resolved if the
// format has them.
//
// ASVS v5.0.0-14.2.6: a persistent NameID that is not a pseudonym is never issued, and the default is a random
// transient one, which says nothing of the user.
func (DefaultNameIDProvider) NameID(_ context.Context, _ *http.Request, req NameIDRequest, session *saml.Session) (*saml.NameID, error) {
	var value string

	switch {
	case req.Format == string(saml.PersistentNameIDFormat):
		return nil, fmt.Errorf("%w: persistent NameIDs need a NameIDProvider that issues them, such as PersistentNameIDProvider", saml.ErrInvalidNameIDPolicy)
	case req.Format == string(saml.TransientNameIDFormat):
		// SAMLCore §8.3.8 has the value follow §1.3.4, which recommends 160 bits. They are from RandReader, which is
		// crypto/rand unless a test replaces it.
		//
		// ASVS v5.0.0-11.5.1: the identifier is 160 bits from a CSPRNG, so it can't be guessed.
		value = base64.RawURLEncoding.EncodeToString(samlcore.RandomBytes(20))
	case session.NameIDFormat != "" && canonicalNameIDFormat(session.NameIDFormat) == req.Format:
		// Not ErrInvalidNameIDPolicy, which would fall back to another format: the session is incomplete.
		if session.NameID == "" {
			return nil, fmt.Errorf("the session has the NameIDFormat %q but no NameID", session.NameIDFormat)
		}

		value = session.NameID
	default:
		return nil, fmt.Errorf("%w: cannot issue a NameID with the format %q", saml.ErrInvalidNameIDPolicy, req.Format)
	}

	return &saml.NameID{
		Format: req.Format,
		Value:  value,
	}, nil
}

// nameIDProvider returns the NameIDProvider of idp, or DefaultNameIDProvider if there is none.
func (idp *Provider) nameIDProvider(ctx context.Context) NameIDProvider {
	if idp.Config.GetNameIDProvider(ctx) != nil {
		return idp.Config.GetNameIDProvider(ctx)
	}

	return DefaultNameIDProvider{}
}

// nameIDFormatHasQualifiers reports whether a NameID of format may carry NameQualifier, SPNameQualifier
// and SPProvidedID. SAMLCore §8.3.6 requires them to be omitted from one of the entity format.
func nameIDFormatHasQualifiers(format string) bool {
	return format != string(saml.EntityNameIDFormat)
}

// nameIDWithoutImpliedQualifiers returns nameID, between an identity provider and a service provider with these entity
// IDs, without the qualifiers that only name them, if its format does not define any. An identifier then has the same
// meaning with them and without them, so one that has them matches one that omits them.
func nameIDWithoutImpliedQualifiers(nameID saml.NameID, identityProvider, serviceProvider string) saml.NameID {
	if samlcore.NameIDFormatDefinesQualifiers(nameID.Format) || !nameIDFormatHasQualifiers(nameID.Format) {
		return nameID
	}

	if nameID.NameQualifier == identityProvider {
		nameID.NameQualifier = ""
	}

	if nameID.SPNameQualifier == serviceProvider {
		nameID.SPNameQualifier = ""
	}

	return nameID
}

// canonicalNameIDFormat returns format, or UnspecifiedNameIDFormat if it is the 2.0 URI of the unspecified format,
// which errata E84 corrects to the 1.1 URI of SAMLCore §8.3.1 and which is the format of no identifier.
func canonicalNameIDFormat(format string) string {
	if format == samlcore.UnspecifiedNameIDFormat {
		return string(saml.UnspecifiedNameIDFormat)
	}

	return format
}

// resolveNameID returns the NameID of the assertion for session, following the NameIDPolicy of the
// request (SAMLCore §3.4.1.1). A format the policy names is the only candidate. A format left open,
// or the encrypted format, which asks for an EncryptedID of any format,
// is chosen from the format of the NameID in the Subject of the request, then those in the metadata
// of the service provider that the NameIDProvider supports, then the format of the session, then
// transient. The unspecified format is only issued when the format is left open: a format the policy
// names must be that of the NameID (errata E15). A transient NameID already asserted to the service
// provider in the session is asserted again, rather than asking the NameIDProvider. The error wraps
// ErrInvalidNameIDPolicy when the policy can't be satisfied.
func (req *AuthnRequest) resolveNameID(session *saml.Session) (*saml.NameID, error) {
	policy := req.Request.NameIDPolicy
	if policy == nil {
		policy = &saml.NameIDPolicy{}
	}

	spEntityID := req.serviceProviderMetadata.EntityID
	spNameQualifier := spEntityID

	if policy.SPNameQualifier != nil && *policy.SPNameQualifier != spEntityID {
		if err := req.IDP.checkAffiliation(req.HTTPRequest, spEntityID, *policy.SPNameQualifier); err != nil {
			return nil, err
		}

		spNameQualifier = *policy.SPNameQualifier
	}

	provider := req.IDP.nameIDProvider(samlcore.RequestContext(req.HTTPRequest))

	var candidates []string

	format := ""
	if policy.Format != nil {
		format = *policy.Format
	}

	switch {
	case format == encryptedNameIDFormat:
		// The identifier that is encrypted can be of any type, and the service provider can't ask for a
		// particular one, so the format is chosen as if it were left open, which prefers the formats of its
		// metadata, as errata E6 suggests. MakeAssertionEl sends the NameID as an EncryptedID.
		if req.spEncryptionKeyDescriptor() == nil {
			return nil, fmt.Errorf("%w: the request requires an EncryptedID, and the service provider has no encryption key", saml.ErrInvalidNameIDPolicy)
		}

		candidates = req.openNameIDFormats(provider, session)
	case !samlcore.IsUnspecifiedNameIDFormat(format):
		candidates = []string{format}
	default:
		candidates = req.openNameIDFormats(provider, session)
	}

	for _, candidate := range candidates {
		nameID, err := req.issueNameID(provider, NameIDRequest{
			IDP:             req.IDP,
			ServiceProvider: req.serviceProviderMetadata,
			Format:          candidate,
			NameQualifier:   req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest)),
			SPNameQualifier: spNameQualifier,
			AllowCreate:     policy.AllowCreate != nil && *policy.AllowCreate,
		}, session)

		if errors.Is(err, saml.ErrInvalidNameIDPolicy) {
			continue
		}

		return nameID, err
	}

	return nil, fmt.Errorf("%w: no NameID could be issued for the formats %q", saml.ErrInvalidNameIDPolicy, candidates)
}

// issueNameID returns the NameID of the format of nameIDReq: the transient NameID already asserted to the
// service provider in the session, if there is one, or otherwise the one the provider issues, completed.
func (req *AuthnRequest) issueNameID(provider NameIDProvider, nameIDReq NameIDRequest, session *saml.Session) (*saml.NameID, error) {
	if nameIDReq.Format == string(saml.TransientNameIDFormat) {
		reused, err := req.participantTransientNameID(session, nameIDReq.SPNameQualifier)
		if err != nil || reused != nil {
			return reused, err
		}
	}

	nameID, err := provider.NameID(samlcore.RequestContext(req.HTTPRequest), req.HTTPRequest, nameIDReq, session)
	if err != nil {
		return nil, err
	}

	if nameID == nil || nameID.Value == "" {
		return nil, fmt.Errorf("the NameIDProvider returned no NameID for the format %q", nameIDReq.Format)
	}

	if nameID.Format == encryptedNameIDFormat {
		return nil, errors.New("the NameIDProvider returned a NameID of the encrypted format, which is not a format of an identifier")
	}

	return req.completeNameID(nameID, nameIDReq.Format, nameIDReq.SPNameQualifier), nil
}

// participantTransientNameID returns the transient NameID that was most recently asserted to the service
// provider in the session with spNameQualifier, as recorded by the SessionParticipantProvider, or nil if
// there is no such NameID or provider. Asserting it again keeps the service provider one
// participant of a logout (SAMLProfiles §4.4.2), whose LogoutRequest names one NameID.
func (req *AuthnRequest) participantTransientNameID(session *saml.Session, spNameQualifier string) (*saml.NameID, error) {
	provider := req.IDP.Store.GetSessionParticipantProvider(samlcore.RequestContext(req.HTTPRequest))
	if provider == nil {
		return nil, nil
	}

	participants, err := provider.SessionParticipants(samlcore.RequestContext(req.HTTPRequest), session)
	if err != nil {
		return nil, fmt.Errorf("cannot load the participants of the session: %w", err)
	}

	var latest *SessionParticipant

	for i := range participants {
		participant := &participants[i]

		if participant.ServiceProviderEntityID != req.serviceProviderMetadata.EntityID ||
			participant.NameID.Format != string(saml.TransientNameIDFormat) ||
			participant.NameID.SPNameQualifier != spNameQualifier {
			continue
		}

		if latest == nil || !participant.IssueInstant.Before(latest.IssueInstant) {
			latest = participant
		}
	}

	if latest == nil {
		return nil, nil
	}

	nameID := latest.NameID

	return &nameID, nil
}

// completeNameID returns a copy of the NameID a provider issued, with an empty Format, SPNameQualifier or NameQualifier
// filled with format, spNameQualifier or the entity ID of the identity provider. The qualifiers are only filled for a
// format that defines them, or if the NameIDPolicy of the request names an SPNameQualifier, but are kept if the
// provider set them. A NameID of the entity format has no qualifiers or SPProvidedID, which SAMLCore §8.3.6 requires to
// be omitted.
func (req *AuthnRequest) completeNameID(nameID *saml.NameID, format, spNameQualifier string) *saml.NameID {
	issued := *nameID

	if issued.Format == "" {
		issued.Format = format
	}

	if !nameIDFormatHasQualifiers(issued.Format) {
		issued.NameQualifier, issued.SPNameQualifier, issued.SPProvidedID = "", "", ""

		return &issued
	}

	defined := samlcore.NameIDFormatDefinesQualifiers(issued.Format)
	requested := req.Request.NameIDPolicy != nil && req.Request.NameIDPolicy.SPNameQualifier != nil

	if issued.SPNameQualifier == "" && (defined || requested) {
		issued.SPNameQualifier = spNameQualifier
	}

	if issued.NameQualifier == "" && defined {
		issued.NameQualifier = req.IDP.entityID(samlcore.RequestContext(req.HTTPRequest))
	}

	return &issued
}

// openNameIDFormats returns the candidate formats when the request leaves the format open: the format
// of the NameID in the Subject of the request, which the assertion must have (SAMLCore §3.4.1), then
// those the service provider is registered with or its metadata lists that provider supports, in order, then the format
// of the session, then transient. The encrypted format is never a candidate, and neither is an empty one. The
// unspecified format of SAMLCore §8.3.1, in which an identifier can be issued like any other, is one only if
// provider lists it, as it is otherwise only a way to leave the format open (SAMLCore §3.4.1.1, errata E84). It
// is a candidate as the 1.1 URI when it is named by the 2.0 URI, which is the format of no identifier.
func (req *AuthnRequest) openNameIDFormats(provider NameIDProvider, session *saml.Session) []string {
	supported := provider.NameIDFormats(samlcore.RequestContext(req.HTTPRequest))
	unspecified := slices.ContainsFunc(supported, func(format string) bool {
		return format != "" && samlcore.IsUnspecifiedNameIDFormat(format)
	})

	var candidates []string

	add := func(format string) {
		format = canonicalNameIDFormat(format)

		switch {
		case format == "", format == encryptedNameIDFormat, slices.Contains(candidates, format):
			// The encrypted format is a request for an EncryptedID, never the format of an identifier.
			return
		case format == string(saml.UnspecifiedNameIDFormat) && !unspecified:
			return
		}

		candidates = append(candidates, format)
	}

	if subject := req.Request.Subject; subject != nil && subject.NameID != nil {
		add(subject.NameID.Format)
	}

	for _, format := range serviceProviderNameIDFormats(req.serviceProviderMetadata) {
		if slices.Contains(supported, format) || (unspecified && samlcore.IsUnspecifiedNameIDFormat(format)) {
			add(format)
		}
	}

	add(session.NameIDFormat)
	add(string(saml.TransientNameIDFormat))

	return candidates
}

// serviceProviderNameIDFormats returns the formats that the service provider is registered with, if it is a
// NameIDFormatsServiceProvider that has any, or else those that its metadata lists.
func serviceProviderNameIDFormats(metadata *saml.EntityDescriptor) []string {
	if registered, ok := metadata.Registration().(NameIDFormatsServiceProvider); ok {
		if formats := registered.GetNameIDFormats(); len(formats) != 0 {
			return formats
		}
	}

	var formats []string

	for _, descriptor := range metadata.SPSSODescriptors {
		for _, format := range descriptor.NameIDFormats {
			formats = append(formats, string(format))
		}
	}

	return formats
}

// checkAffiliation returns an error unless affiliationID is the entity ID of an affiliation, which is
// current and lists serviceProviderID as a member (SAMLMeta §2.5). It uses the ServiceProviderProvider
// directly, because an affiliation has no SPSSODescriptor. The error wraps ErrInvalidNameIDPolicy,
// unless the ServiceProviderProvider failed for another reason than that the entity doesn't exist.
//
// ASVS v5.0.0-8.2.2: only a current member of an affiliation, as the metadata of it lists, may use an identifier of the
// affiliation.
func (idp *Provider) checkAffiliation(r *http.Request, serviceProviderID, affiliationID string) error {
	entity, err := idp.registeredMetadata(samlcore.RequestContext(r), affiliationID)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%w: the affiliation %q is unknown", saml.ErrInvalidNameIDPolicy, affiliationID)
	case err != nil:
		return fmt.Errorf("cannot get the affiliation %q: %w", affiliationID, err)
	case entity.EntityID != affiliationID:
		return fmt.Errorf("%w: the metadata returned for the affiliation %q is of %q", saml.ErrInvalidNameIDPolicy, affiliationID, entity.EntityID)
	case entity.AffiliationDescriptor == nil:
		return fmt.Errorf("%w: the entity %q is not an affiliation", saml.ErrInvalidNameIDPolicy, affiliationID)
	}

	now := idp.now(samlcore.RequestContext(r))

	if idp.clockSkew(samlcore.RequestContext(r)).ExpiredAt(entity.ValidUntil.Time, now) || idp.clockSkew(samlcore.RequestContext(r)).ExpiredAt(entity.AffiliationDescriptor.ValidUntil.Time, now) {
		return fmt.Errorf("%w: the affiliation %q has expired", saml.ErrInvalidNameIDPolicy, affiliationID)
	}

	if !slices.Contains(entity.AffiliationDescriptor.AffiliateMembers, serviceProviderID) {
		return fmt.Errorf("%w: the service provider %q is not a member of the affiliation %q", saml.ErrInvalidNameIDPolicy, serviceProviderID, affiliationID)
	}

	return nil
}
