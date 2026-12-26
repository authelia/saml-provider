// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServiceProvidersOfDoesNotChangeTheGroup(t *testing.T) {
	own := &Extensions{EntityAttributes: &EntityAttributes{Attributes: []Attribute{entityAttribute(EntityCategoryAttributeName, EntityCategoryPersonalized)}}}
	group := &EntitiesDescriptor{
		Extensions: &Extensions{EntityAttributes: &EntityAttributes{Attributes: []Attribute{entityAttribute(EntityCategoryAttributeName, EntityCategoryAnonymous)}}},
		EntityDescriptors: []EntityDescriptor{
			{EntityID: "https://one.example.org/sp", Extensions: own, SPSSODescriptors: []SPSSODescriptor{{}}},
			{EntityID: "https://two.example.org/sp", SPSSODescriptors: []SPSSODescriptor{{}}},
		},
	}

	entities := serviceProvidersOf(group, RelaxedTime{}, nil, nil)
	require.Len(t, entities, 2)
	assert.Equal(t, entities[0].EntityCategories(), []string{EntityCategoryPersonalized, EntityCategoryAnonymous})
	assert.Equal(t, entities[1].EntityCategories(), []string{EntityCategoryAnonymous})

	assert.Len(t, own.EntityAttributes.Attributes, 1)
	assert.Len(t, group.Extensions.EntityAttributes.Attributes, 1)
	assert.Nil(t, group.EntityDescriptors[1].Extensions)
}

func entityAttribute(name string, values ...string) Attribute {
	attribute := Attribute{Name: name, NameFormat: uriAttrNameFormat}
	for _, value := range values {
		attribute.Values = append(attribute.Values, AttributeValue{Value: value})
	}

	return attribute
}
