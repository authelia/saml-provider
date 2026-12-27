// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"fmt"
	"slices"

	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// ParseIdentityProvidersMetadata parses metadata which is an EntityDescriptor, or an EntitiesDescriptor, such as the
// aggregate of a federation, and returns each entity in it, or in a group within it, that has an identity provider
// descriptor, the entities of a group before those of the groups within it. There may be none. Each has the earliest
// validUntil, and the shortest cacheDuration, of its own and those of the groups around it (SAMLMeta §2.3.1 and
// §4.3.1), and the entity attributes of those groups after its own. Metadata from a source that doesn't authenticate it
// must be verified with a MetadataVerifier first, and the XML that it returns parsed:
// samlsp.ParseIdentityProviderMetadata does that, chooses the identity provider and refuses metadata that has expired.
func ParseIdentityProvidersMetadata(data []byte) ([]*EntityDescriptor, error) {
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

	group := &EntitiesDescriptor{}

	switch root.XMLName {
	case xml.Name{Space: xmlutil.MetadataNamespace, Local: "EntityDescriptor"}:
		group.EntityDescriptors = make([]EntityDescriptor, 1)
		if err := xml.Unmarshal(data, &group.EntityDescriptors[0]); err != nil {
			return nil, err
		}
	case xml.Name{Space: xmlutil.MetadataNamespace, Local: "EntitiesDescriptor"}:
		if err := xml.Unmarshal(data, group); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("expected element type <EntityDescriptor> or <EntitiesDescriptor> but have <%s>", root.XMLName.Local)
	}

	return identityProvidersOf(group, RelaxedTime{}, "", nil, nil), nil
}

// identityProvidersOf is serviceProvidersOf for the entities that have an identity provider descriptor, which also
// have the shortest cacheDuration of their own, that of group and cacheDuration, where zero counts as none.
func identityProvidersOf(group *EntitiesDescriptor, validUntil RelaxedTime, cacheDuration XSDDuration, inherited []Attribute, entities []*EntityDescriptor) []*EntityDescriptor {
	validUntil = earliestValidUntil(validUntil, group.ValidUntil)
	cacheDuration = shortestCacheDuration(cacheDuration, group.CacheDuration)

	if group.Extensions != nil && group.Extensions.EntityAttributes != nil {
		// A new slice, as the groups within this one must not share what they append to it.
		inherited = slices.Concat(group.Extensions.EntityAttributes.Attributes, inherited)
	}

	for i := range group.EntityDescriptors {
		entity := group.EntityDescriptors[i]
		if len(entity.IDPSSODescriptors) == 0 {
			continue
		}

		entity.ValidUntil = earliestValidUntil(entity.ValidUntil, validUntil)
		entity.CacheDuration = shortestCacheDuration(entity.CacheDuration, cacheDuration)
		entity.Extensions = inheritEntityAttributes(entity.Extensions, inherited)
		entities = append(entities, &entity)
	}

	for i := range group.EntitiesDescriptors {
		entities = identityProvidersOf(&group.EntitiesDescriptors[i], validUntil, cacheDuration, inherited, entities)
	}

	return entities
}

// shortestCacheDuration returns the shorter of a and b, where one that isn't there, or isn't an xsd:duration, counts as
// no cacheDuration.
func shortestCacheDuration(a, b XSDDuration) XSDDuration {
	limitA, okA := cacheLimitOf(a)
	limitB, okB := cacheLimitOf(b)

	switch {
	case okA && (!okB || limitA <= limitB):
		return a
	case okB:
		return b
	default:
		return ""
	}
}
