// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"time"

	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// expiredMetadataError is the error of a service provider whose metadata has expired. It wraps
// ErrServiceProviderMetadataExpired and [os.ErrNotExist], so that a caller which takes the service provider for unknown
// still does.
type expiredMetadataError struct {
	serviceProviderID string
}

func (e *expiredMetadataError) Error() string {
	return fmt.Sprintf("the metadata of service provider %q has expired", e.serviceProviderID)
}

func (e *expiredMetadataError) Unwrap() []error {
	return []error{ErrServiceProviderMetadataExpired, os.ErrNotExist}
}

// CurrentMetadata returns metadata without the service provider descriptors whose validUntil has
// passed, or nil if the metadata itself has expired or has no descriptor left, SAMLMeta §2.3.2 and
// §2.4.1. A validUntil has passed once it is MaxClockSkew before now, as the clock of whoever published
// the metadata may be behind (SAML2Int SDP-G01). A validUntil that is the zero time is absent.
func (idp *IdentityProvider) CurrentMetadata(ctx context.Context, metadata *EntityDescriptor, now time.Time) *EntityDescriptor {
	if metadata == nil {
		return nil
	}

	if idp.clockSkew(ctx).expiredAt(metadata.ValidUntil.Time, now) {
		return nil
	}

	current := *metadata

	current.SPSSODescriptors = slices.DeleteFunc(slices.Clone(metadata.SPSSODescriptors), func(descriptor SPSSODescriptor) bool {
		return idp.clockSkew(ctx).expiredAt(descriptor.ValidUntil.Time, now)
	})
	if len(current.SPSSODescriptors) == 0 {
		return nil
	}

	return &current
}

// serviceProvider returns the current metadata of the service provider from the ServiceProviderProvider, or an
// error that wraps [os.ErrNotExist] if it has none, if it is that of another entity, or if it has expired, whatever
// the provider does about expiry. A provider may find that of another entity by a lookup which ignores case, for
// example, but entity IDs are compared exactly (SAMLCore §1.3.1), and the assertion would be for an entity that
// didn't ask for it. The error of metadata that has expired also wraps ErrServiceProviderMetadataExpired, as invalid
// metadata must not be used (SAMLMeta §4.3.2, errata E94). A caller that answers with ErrUnknownServiceProvider wraps
// the error, so that the application can tell the two apart.
func (idp *IdentityProvider) serviceProvider(r *http.Request, serviceProviderID string) (*EntityDescriptor, error) {
	metadata, err := idp.registeredMetadata(requestContext(r), serviceProviderID)
	if err != nil {
		return nil, err
	}

	if metadata.EntityID != serviceProviderID {
		idp.observe(r, requestState{serviceProvider: serviceProviderID}.warning(EventMetadataMismatch,
			ErrUnknownServiceProvider.WithDebugf("the metadata returned for service provider %q is of %q", serviceProviderID, metadata.EntityID)))

		return nil, os.ErrNotExist
	}

	current := idp.CurrentMetadata(requestContext(r), metadata, idp.now(requestContext(r)))
	if current == nil {
		err = &expiredMetadataError{serviceProviderID: serviceProviderID}

		idp.observe(r, requestState{serviceProvider: serviceProviderID}.warning(EventMetadataExpired,
			ErrUnknownServiceProvider.WithDebugError(err)))

		return nil, err
	}

	return current, nil
}

// registeredMetadata returns the metadata of the service provider or affiliation that the ServiceProviderProvider has for
// the entity ID, or [os.ErrNotExist] if it has none.
func (idp *IdentityProvider) registeredMetadata(ctx context.Context, entityID string) (*EntityDescriptor, error) {
	registered, err := idp.Store.GetServiceProvider(ctx, entityID)
	if err != nil {
		return nil, err
	}

	if registered == nil {
		return nil, os.ErrNotExist
	}

	metadata := registered.GetMetadata()
	if metadata == nil {
		return nil, os.ErrNotExist
	}

	if _, ok := registered.(*EntityDescriptor); ok {
		return metadata, nil
	}

	// The metadata belongs to the application, which may share it, so the registration is set on a copy.
	carrier := *metadata
	carrier.registration = registered

	return &carrier, nil
}

// ParseServiceProviderMetadata parses the metadata of a service provider. If data is a group of
// entities, it returns the first entity that has a service provider descriptor, as
// ParseServiceProvidersMetadata does. Metadata from a source that doesn't authenticate it must be verified with
// a MetadataVerifier first, and the XML that it returns parsed.
func ParseServiceProviderMetadata(data []byte) (*EntityDescriptor, error) {
	entities, err := ParseServiceProvidersMetadata(data)
	if err != nil {
		return nil, err
	}

	return entities[0], nil
}

// ParseServiceProvidersMetadata parses metadata which is an EntityDescriptor, and returns it, or an
// EntitiesDescriptor, such as the aggregate of a federation, and returns each entity in it, or in a group within
// it, that has a service provider descriptor, the entities of a group before those of the groups within it. An entity in a group is no longer valid after the
// earliest validUntil of the groups around it, SAMLMeta §2.3.1. Metadata from a source that doesn't authenticate it
// must be verified with a MetadataVerifier first, and the XML that it returns parsed.
func ParseServiceProvidersMetadata(data []byte) ([]*EntityDescriptor, error) {
	if err := xmlrv.Validate(data); err != nil {
		return nil, err
	}

	var root struct {
		XMLName xml.Name
	}

	if err := xml.Unmarshal(data, &root); err != nil { //nolint:gosec // G709: validated above, into a fixed type.
		return nil, err
	}

	switch root.XMLName {
	case xml.Name{Space: xmlutil.MetadataNamespace, Local: "EntityDescriptor"}:
		metadata := &EntityDescriptor{}
		if err := xml.Unmarshal(data, metadata); err != nil { //nolint:gosec // G709: as above.
			return nil, err
		}

		return []*EntityDescriptor{metadata}, nil
	case xml.Name{Space: xmlutil.MetadataNamespace, Local: "EntitiesDescriptor"}:
		group := &EntitiesDescriptor{}
		if err := xml.Unmarshal(data, group); err != nil { //nolint:gosec // G709: as above.
			return nil, err
		}

		entities := serviceProvidersOf(group, RelaxedTime{}, nil, nil)
		if len(entities) == 0 {
			return nil, errors.New("metadata contained no service provider metadata")
		}

		return entities, nil
	default:
		return nil, fmt.Errorf("expected element type <EntityDescriptor> or <EntitiesDescriptor> but have <%s>", root.XMLName.Local)
	}
}

// serviceProvidersOf appends to entities each entity of group and of the groups within it that has a service
// provider descriptor, with the earliest of its own validUntil, that of group and validUntil, the earliest of the
// groups around group. The zero time counts as no validUntil.
//
// Each entity also has the entity attributes of group and of the groups around group, which are inherited, after
// its own, those of the nearest group first: the attributes in the Extensions of an EntitiesDescriptor "are bound
// to each EntityDescriptor within" it (SAML V2.0 Metadata Extension for Entity Attributes §2.3). The Extensions of
// such an entity are a copy, so group is not changed.
func serviceProvidersOf(group *EntitiesDescriptor, validUntil RelaxedTime, inherited []Attribute, entities []*EntityDescriptor) []*EntityDescriptor {
	validUntil = earliestValidUntil(validUntil, group.ValidUntil)

	if group.Extensions != nil && group.Extensions.EntityAttributes != nil {
		// A new slice, as the groups within this one must not share what they append to it.
		inherited = slices.Concat(group.Extensions.EntityAttributes.Attributes, inherited)
	}

	for i := range group.EntityDescriptors {
		entity := group.EntityDescriptors[i]
		if len(entity.SPSSODescriptors) == 0 {
			continue
		}

		entity.ValidUntil = earliestValidUntil(entity.ValidUntil, validUntil)
		entity.Extensions = inheritEntityAttributes(entity.Extensions, inherited)
		entities = append(entities, &entity)
	}

	for i := range group.EntitiesDescriptors {
		entities = serviceProvidersOf(&group.EntitiesDescriptors[i], validUntil, inherited, entities)
	}

	return entities
}

// inheritEntityAttributes returns extensions, or a copy of them that also has the entity attributes inherited
// if there are any. Each attribute is a copy, so a change to one entity is not a change to another.
func inheritEntityAttributes(extensions *Extensions, inherited []Attribute) *Extensions {
	if len(inherited) == 0 {
		return extensions
	}

	result := &Extensions{}
	if extensions != nil {
		*result = *extensions
	}

	var attributes []Attribute
	if result.EntityAttributes != nil {
		attributes = slices.Clone(result.EntityAttributes.Attributes)
	}

	for _, attribute := range inherited {
		attributes = append(attributes, attribute.clone())
	}

	result.EntityAttributes = &EntityAttributes{Attributes: attributes}

	return result
}

// earliestValidUntil returns the earlier of a and b, where the zero time counts as no validUntil.
func earliestValidUntil(a, b RelaxedTime) RelaxedTime {
	if a.IsZero() || (!b.IsZero() && b.Before(a.Time)) {
		return b
	}

	return a
}

// CheckServiceProviderMetadata returns an error if the metadata of a service provider can't be used
// to register it: a key descriptor has an unrecognized use, the metadata has expired at now, or the
// identity provider would refuse to send a response to every HTTP-POST assertion consumer service that
// has not expired, as the service could then never receive an assertion. See
// IdentityProviderConfig.AllowInsecureServiceProviderEndpoints.
func (idp *IdentityProvider) CheckServiceProviderMetadata(ctx context.Context, metadata *EntityDescriptor, now time.Time) error {
	for _, descriptor := range metadata.SPSSODescriptors {
		for _, keyDescriptor := range descriptor.KeyDescriptors {
			switch keyDescriptor.Use {
			case "", "encryption", "signing":
			default:
				return fmt.Errorf("metadata has a key descriptor with an unrecognized use %q", keyDescriptor.Use)
			}
		}
	}

	if len(metadata.SPSSODescriptors) == 0 {
		return errors.New("metadata contained no service provider metadata")
	}

	// Only the descriptors that have not expired are served, so only their endpoints are checked.
	current := idp.CurrentMetadata(ctx, metadata, now)
	if current == nil {
		return errors.New("the metadata has expired")
	}

	var refused error

	for _, descriptor := range current.SPSSODescriptors {
		for _, endpoint := range descriptor.AssertionConsumerServices {
			if endpoint.Binding != HTTPPostBinding && endpoint.Binding != HTTPPostSimpleSignBinding {
				continue
			}

			if err := idp.CheckServiceProviderEndpoint(ctx, endpoint.Location); err != nil {
				refused = err
				continue
			}

			return nil
		}
	}

	return refused
}
