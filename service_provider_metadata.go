// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"errors"
	"fmt"
	"slices"

	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// ParseServiceProvidersMetadata parses metadata which is an EntityDescriptor, and returns it, or an
// EntitiesDescriptor, such as the aggregate of a federation, and returns each entity in it, or in a group within
// it, that has a service provider descriptor, the entities of a group before those of the groups within it. An entity in a group is no longer valid after the
// earliest validUntil of the groups around it, SAMLMeta §2.3.1. Metadata from a source that doesn't authenticate it
// must be verified with a MetadataVerifier first, and the XML that it returns parsed.
func ParseServiceProvidersMetadata(data []byte) ([]*EntityDescriptor, error) {
	// ASVS v5.0.0-1.5.1, v5.0.0-1.5.3: an XML parser must be restrictive, and parsers of the same data must agree on
	// it. A DTD is refused, so there are no entities to resolve, and so is a token that does not survive a round trip.
	if err := xmlrv.Validate(data); err != nil {
		return nil, err
	}

	var root struct {
		XMLName xml.Name
	}

	if err := xml.Unmarshal(data, &root); err != nil {
		return nil, err
	}

	switch root.XMLName {
	case xml.Name{Space: xmlutil.MetadataNamespace, Local: "EntityDescriptor"}:
		metadata := &EntityDescriptor{}
		if err := xml.Unmarshal(data, metadata); err != nil {
			return nil, err
		}

		return []*EntityDescriptor{metadata}, nil
	case xml.Name{Space: xmlutil.MetadataNamespace, Local: "EntitiesDescriptor"}:
		group := &EntitiesDescriptor{}
		if err := xml.Unmarshal(data, group); err != nil {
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
		attributes = append(attributes, attribute.Clone())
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
