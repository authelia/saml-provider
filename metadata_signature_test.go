// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseServiceProvidersMetadataRefuses(t *testing.T) {
	_, err := ParseServiceProvidersMetadata([]byte(`<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:EntityDescriptor entityID="https://idp.example.org/"/></md:EntitiesDescriptor>`))
	assert.ErrorContains(t, err, "metadata contained no service provider metadata")

	_, err = ParseServiceProvidersMetadata([]byte(`<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/>`))
	assert.ErrorContains(t, err, "expected element type <EntityDescriptor> or <EntitiesDescriptor> but have <Response>")

	_, err = ParseServiceProvidersMetadata([]byte(`<EntityDescriptor xmlns="urn:example" entityID="x"/>`))
	assert.ErrorContains(t, err, "expected element type")
}
