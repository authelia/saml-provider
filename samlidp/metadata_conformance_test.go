// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestMetadataOmitsUnsetAttributes(t *testing.T) {
	metadata := &saml.EntityDescriptor{
		EntityID:              "https://affiliation.example.com",
		SPSSODescriptors:      []saml.SPSSODescriptor{{}},
		AffiliationDescriptor: &saml.AffiliationDescriptor{AffiliationOwnerID: "https://sp.example.com"},
	}

	out, parsed := roundTripEntity(t, metadata)
	assert.NotContains(t, out, "validUntil")
	assert.NotContains(t, out, "cacheDuration")
	assert.NotContains(t, out, " ID=")
	assert.True(t, parsed.ValidUntil.IsZero())
	assert.NotNil(t, (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).CurrentMetadata(context.Background(), parsed, time.Now()))

	buf, err := json.Marshal(metadata)
	require.NoError(t, err)

	var decoded saml.EntityDescriptor

	require.NoError(t, json.Unmarshal(buf, &decoded))
	assert.True(t, decoded.SPSSODescriptors[0].ValidUntil.IsZero())
	assert.True(t, decoded.AffiliationDescriptor.ValidUntil.IsZero())
}

func entityMetadata(attributes, content string) string {
	return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com" ` + attributes + `>` + content + `</md:EntityDescriptor>`
}

func spRole(attributes, content string) string {
	return `<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" ` + attributes + `>` + content + `</md:SPSSODescriptor>`
}

func parseEntity(t *testing.T, data string) *saml.EntityDescriptor {
	t.Helper()

	metadata := &saml.EntityDescriptor{}
	require.NoError(t, xml.Unmarshal([]byte(data), metadata))

	return metadata
}

func roundTripEntity(t *testing.T, metadata *saml.EntityDescriptor) (string, *saml.EntityDescriptor) {
	t.Helper()

	buf, err := xml.Marshal(metadata)
	require.NoError(t, err)

	return string(buf), parseEntity(t, string(buf))
}
