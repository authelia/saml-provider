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
	"unicode/utf8"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlrv"
)

// IdentityProviderMetadataProvider gives a Provider the metadata of its identity provider. An
// IdentityProviderMetadataResolver is one.
type IdentityProviderMetadataProvider interface {
	// IdentityProviderMetadata returns the metadata, or an error if there is none. It is called for everything that the
	// service provider does with it, also concurrently, so it must not wait for a request, and what it returns must not
	// be changed afterwards. It needn't check whether the metadata has expired, as the Provider does.
	IdentityProviderMetadata() (*saml.EntityDescriptor, error)
}

// CurrentIDPMetadata returns the metadata of the identity provider that the service provider uses now: that of
// IDPMetadataProvider, or IDPMetadata if that isn't set, without each IDPSSODescriptor whose validUntil has passed. It
// also leaves out each AttributeAuthorityDescriptor that has expired, which may leave none. It
// returns ErrIDPMetadataExpired if the metadata itself has expired or no IDPSSODescriptor is left (SAMLMeta §2.3.2,
// §2.4.1 and §4.3.1). A validUntil has passed once it is MaxClockSkew ago. With AllowExpiredIDPMetadata the metadata
// is returned as it is. Metadata without an entityID, or with one of more than 1024 characters, is refused
// (SAMLMeta §2.2.1, §2.3.2). It must not be changed.
func (sp *Provider) CurrentIDPMetadata(ctx context.Context) (*saml.EntityDescriptor, error) {
	metadata := sp.metadata

	if metadata == nil {
		var err error
		if metadata, err = sp.Store.GetIdentityProviderMetadata(ctx); err != nil {
			return nil, fmt.Errorf("cannot get the metadata of the identity provider: %w", err)
		}
	}

	if metadata == nil {
		return nil, errNoIDPMetadata
	}

	if err := checkIDPEntityID(metadata.EntityID); err != nil {
		return nil, err
	}

	if sp.Config.GetAllowExpiredIDPMetadata(ctx) {
		return metadata, nil
	}

	return currentIdentityProvider(metadata, sp.clockSkew(ctx), sp.now(ctx))
}

// checkIDPEntityID returns an error unless entityID, that of the metadata of the identity provider, isn't blank and is no
// longer than SAMLMeta §2.2.1 allows. Every error that says which identity provider was expected has it in full.
func checkIDPEntityID(entityID string) error {
	switch {
	case strings.TrimSpace(entityID) == "":
		return errNoIDPEntityID
	case utf8.RuneCountInString(entityID) > maxIDPEntityIDLength:
		return errIDPEntityIDTooLong
	default:
		return nil
	}
}

// withCurrentIDPMetadata returns a copy of the service provider whose IDPMetadata is what CurrentIDPMetadata returns
// now, and stays that. An operation that uses the metadata more than once uses the copy throughout, so that a refresh
// in between can't have it verify a signature with the key of one identity provider and then compare the Issuer with
// another (the Issuer says who issued the message, SAMLCore §2.2.5). The copy still checks the expiry of the metadata
// at each use, so that an answer received after the metadata expired is refused (SAMLMeta §4.3.2).
func (sp *Provider) withCurrentIDPMetadata(ctx context.Context) (*Provider, error) {
	metadata, err := sp.CurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	return &Provider{Store: sp.Store, Config: sp.Config, metadata: metadata}, nil
}

// errNoIDPEndpoint returns the error for a message that the metadata of the identity provider has no endpoint for.
// Sent without one, it would go to the page that it is sent from.
func errNoIDPEndpoint(service, binding string) error {
	return fmt.Errorf("the metadata of the identity provider has no %s for the binding %s", service, binding)
}

// noIDPEndpoint is errNoIDPEndpoint for an endpoint that a user is sent to, or an error that wraps ErrInsecureEndpoint
// if there is one that is only not used because it is insecure.
func (sp *Provider) noIDPEndpoint(ctx context.Context, service, binding string) error {
	for _, descriptor := range sp.metadata.IDPSSODescriptors {
		endpoints := descriptor.SingleSignOnServices
		if service == "SingleLogoutService" {
			endpoints = descriptor.SingleLogoutServices
		}

		for _, endpoint := range endpoints {
			if endpoint.Binding != binding {
				continue
			}

			if err := sp.checkIDPEndpoint(ctx, endpoint.Location); err != nil {
				return err
			}

			if err := sp.checkIDPEndpoint(ctx, samlcore.EndpointResponseLocation(endpoint)); err != nil {
				return err
			}
		}
	}

	return errNoIDPEndpoint(service, binding)
}

// checkIDPEndpoint returns an error that wraps ErrInsecureEndpoint unless location, which a user is sent to, is an
// absolute https URL, an http URL that is on a loopback host or that AllowInsecureIdentityProviderEndpoints allows, or
// empty, as it is for a message that is not sent to an endpoint of the metadata.
func (sp *Provider) checkIDPEndpoint(ctx context.Context, location string) error {
	if location == "" || samlcore.IsSecureEndpointLocation(location) || sp.Config.GetAllowInsecureIdentityProviderEndpoints(ctx) && samlcore.EndpointScheme(location) == "http" {
		return nil
	}

	return fmt.Errorf("cannot send the user to %q: %w", location, saml.ErrInsecureEndpoint)
}

// currentIdentityProvider returns metadata without the identity provider, authentication authority and attribute
// authority descriptors that have expired at now, or ErrIDPMetadataExpired if the metadata has, or no identity provider
// descriptor is left. Metadata that never had one of those is not refused for it.
func currentIdentityProvider(metadata *saml.EntityDescriptor, skew timeutil.Skew, now time.Time) (*saml.EntityDescriptor, error) {
	if skew.ExpiredAt(metadata.ValidUntil.Time, now) {
		return nil, saml.ErrIDPMetadataExpired
	}

	expired := func(descriptor saml.IDPSSODescriptor) bool {
		return skew.ExpiredAt(descriptor.ValidUntil.Time, now)
	}

	expiredAuthn := func(descriptor saml.AuthnAuthorityDescriptor) bool {
		return skew.ExpiredAt(descriptor.ValidUntil.Time, now)
	}

	expiredAuthority := func(descriptor saml.AttributeAuthorityDescriptor) bool {
		return skew.ExpiredAt(descriptor.ValidUntil.Time, now)
	}

	if !slices.ContainsFunc(metadata.IDPSSODescriptors, expired) && !slices.ContainsFunc(metadata.AuthnAuthorityDescriptors, expiredAuthn) &&
		!slices.ContainsFunc(metadata.AttributeAuthorityDescriptors, expiredAuthority) {
		return metadata, nil
	}

	current := *metadata
	current.AuthnAuthorityDescriptors = slices.DeleteFunc(slices.Clone(metadata.AuthnAuthorityDescriptors), expiredAuthn)
	current.AttributeAuthorityDescriptors = slices.DeleteFunc(slices.Clone(metadata.AttributeAuthorityDescriptors), expiredAuthority)

	current.IDPSSODescriptors = slices.DeleteFunc(slices.Clone(metadata.IDPSSODescriptors), expired)
	if len(metadata.IDPSSODescriptors) != 0 && len(current.IDPSSODescriptors) == 0 {
		return nil, saml.ErrIDPMetadataExpired
	}

	return &current, nil
}

// IdentityProviderMetadataOptions are how ParseIdentityProviderMetadata decides whether to trust metadata, and which
// entity in it to return.
type IdentityProviderMetadataOptions struct {
	// EntityID is the entity ID of the identity provider. It is required for metadata that has several, such as the
	// aggregate of a federation, as which of them to trust is not for the order of the document to decide, and with a
	// Verifier. If it is set, metadata without that identity provider is refused.
	EntityID string

	// Verifier verifies the signature on the root element of the metadata, and only the element that the signature
	// covers is used. Without one a signature is not looked at, so the metadata must come from a source that
	// authenticates it (SAML2Int SDP-MD02). It needs an EntityID: a federation signs the metadata of all of its members
	// with the same key, so the signature alone doesn't say that the metadata is that of the identity provider.
	Verifier *saml.MetadataVerifier

	// MaxValidity, when it isn't zero, refuses metadata whose root element has no validUntil, or one that is further
	// in the future, as SAML2Int SDP-MD03 requires. It bounds how long a key that was withdrawn can still be used by
	// someone who replays the last metadata that had it. DefaultMetadataMaxValidity is what suits a large federation.
	// Zero accepts both, as the metadata of many identity providers has no validUntil.
	MaxValidity time.Duration

	// MaxClockSkew is how far the clock of the publisher may be behind or ahead, which is allowed for wherever a
	// validUntil is checked (SAML2Int SDP-G01). Zero means three minutes, and a negative value means none. A Verifier
	// whose MaxClockSkew is zero uses this one.
	MaxClockSkew time.Duration

	// Clock gives the time that the metadata must be valid at. If it is nil, it is that of the system. A Verifier whose
	// Clock is nil uses this one.
	Clock saml.Clock
}

// ParseIdentityProviderMetadata parses the metadata of an identity provider, which is an EntityDescriptor, or is in an
// EntitiesDescriptor or a group within it. It returns an error unless there is exactly one entity with an
// IDPSSODescriptor, and with the EntityID of opts if it is set. That entity must have an entityID (SAMLMeta §2.3.2).
//
// The entity that is returned has the earliest validUntil, and the shortest cacheDuration, of its own and those of the
// groups around it (SAMLMeta §2.3.1 and §4.3.1). Metadata that has expired is refused.
func ParseIdentityProviderMetadata(data []byte, opts IdentityProviderMetadataOptions) (*saml.EntityDescriptor, error) {
	return opts.parse(data, timeutil.Now(opts.Clock))
}

// parse is ParseIdentityProviderMetadata at now, which is also when a Verifier that has no Clock verifies.
func (opts IdentityProviderMetadataOptions) parse(data []byte, now time.Time) (*saml.EntityDescriptor, error) {
	if opts.MaxValidity < 0 {
		return nil, errors.New("MaxValidity must not be negative")
	}

	if opts.Verifier != nil && opts.EntityID == "" {
		return nil, errVerifierWithoutEntityID
	}

	source := samlcore.MetadataLoaderSource{
		MaxValidity: opts.MaxValidity, AllowMissingValidUntil: opts.MaxValidity == 0,
		Skew: timeutil.NewSkew(opts.MaxClockSkew),
	}

	if opts.Verifier != nil {
		// From here on data is the element that the signature covers, and nothing else of what was received is used.
		var err error
		if data, err = samlcore.MetadataVerifierWithDefaults(opts.Verifier, opts.MaxClockSkew, saml.FixedClock(now)).Verify(data); err != nil {
			return nil, err
		}
	}

	// This is before the document is read for anything else.
	if err := xmlrv.Validate(data); err != nil {
		return nil, err
	}

	validUntil, _, err := samlcore.MetadataRootValidity(data)
	if err != nil {
		return nil, err
	}

	if err = source.CheckValidUntil(validUntil, now); err != nil {
		return nil, err
	}

	entities, err := saml.ParseIdentityProvidersMetadata(data)
	if err != nil {
		return nil, err
	}

	entity, err := chooseIdentityProvider(entities, opts.EntityID)
	if err != nil {
		return nil, err
	}

	if err = checkIDPEntityID(entity.EntityID); err != nil {
		return nil, err
	}

	if _, err = currentIdentityProvider(entity, source.Skew, now); err != nil {
		return nil, err
	}

	return entity, nil
}

// chooseIdentityProvider returns the only one of entities, or the only one with the entity ID if it isn't empty.
func chooseIdentityProvider(entities []*saml.EntityDescriptor, entityID string) (*saml.EntityDescriptor, error) {
	if entityID == "" {
		switch len(entities) {
		case 0:
			return nil, errors.New("metadata contained no identity provider metadata")
		case 1:
			return entities[0], nil
		default:
			return nil, fmt.Errorf("metadata has %d identity providers, so the entity ID of the one to use must be set", len(entities))
		}
	}

	var chosen *saml.EntityDescriptor

	for _, entity := range entities {
		if entity.EntityID != entityID {
			continue
		}

		if chosen != nil {
			return nil, fmt.Errorf("metadata has more than one identity provider %q", entityID)
		}

		chosen = entity
	}

	if chosen == nil {
		return nil, fmt.Errorf("metadata has no identity provider %q", entityID)
	}

	return chosen, nil
}
