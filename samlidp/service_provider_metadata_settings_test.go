// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"crypto/x509"
	"encoding/xml"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestNewServiceProviderMetadataRoundTripsThroughTheParser(t *testing.T) {
	_, signing := newRolloverTestRSAKey(t)
	_, encryption := newRolloverTestRSAKey(t)

	metadata, err := saml.NewServiceProviderMetadata(saml.ServiceProviderSettings{
		EntityID: settingsEntityID,
		AssertionConsumerServices: []saml.IndexedEndpoint{
			{Binding: saml.HTTPPostBinding, Location: " " + settingsACS + " ", Index: 0},
			{Binding: saml.HTTPArtifactBinding, Location: settingsACS, Index: 1, IsDefault: new(true)},
		},
		SingleLogoutServices:   []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: settingsSLO, ResponseLocation: settingsSLO + "/response"}},
		SigningCertificates:    []*x509.Certificate{signing},
		EncryptionCertificates: []*x509.Certificate{encryption},
		NameIDFormats:          []saml.NameIDFormat{saml.PersistentNameIDFormat},
		AuthnRequestsSigned:    new(true),
		WantAssertionsSigned:   new(true),
	})
	require.NoError(t, err)

	data, err := xml.Marshal(metadata)
	require.NoError(t, err)

	parsed, err := ParseServiceProviderMetadata(data)
	require.NoError(t, err)

	assert.Equal(t, parsed.EntityID, settingsEntityID)
	require.Len(t, parsed.SPSSODescriptors, 1)

	descriptor := parsed.SPSSODescriptors[0]
	assert.Equal(t, descriptor.ProtocolSupportEnumeration, "urn:oasis:names:tc:SAML:2.0:protocol")
	require.Len(t, descriptor.AssertionConsumerServices, 2)
	assert.Equal(t, descriptor.AssertionConsumerServices[0].Location, settingsACS)
	assert.Equal(t, descriptor.AssertionConsumerServices[1].Binding, saml.HTTPArtifactBinding)
	assert.Equal(t, *descriptor.AssertionConsumerServices[1].IsDefault, true)
	assert.Equal(t, descriptor.SingleLogoutServices, []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: settingsSLO, ResponseLocation: settingsSLO + "/response"}})
	assert.Equal(t, descriptor.NameIDFormats, []saml.NameIDFormat{saml.PersistentNameIDFormat})
	assert.Equal(t, *descriptor.AuthnRequestsSigned, true)
	assert.Equal(t, *descriptor.WantAssertionsSigned, true)
	assert.Equal(t, signingCertificates(t, descriptor.KeyDescriptors), []string{encodeCertificate(signing)})

	keys, err := serviceProviderSigningKeys(parsed)
	require.NoError(t, err)
	require.Len(t, keys, 1)

	var encryptionKeys []string

	for _, keyDescriptor := range descriptor.KeyDescriptors {
		if keyDescriptor.Use == "encryption" {
			encryptionKeys = append(encryptionKeys, keyDescriptor.KeyInfo.X509Data.X509Certificates[0].Data)
		}
	}

	assert.Equal(t, encryptionKeys, []string{encodeCertificate(encryption)})

	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}
	require.NoError(t, idp.CheckServiceProviderMetadata(t.Context(), metadata, testNow()))
	require.NoError(t, idp.CheckServiceProviderMetadata(t.Context(), parsed, testNow()))
}

func TestNewServiceProviderMetadataLeavesOptionalPartsOut(t *testing.T) {
	metadata, err := saml.NewServiceProviderMetadata(saml.ServiceProviderSettings{
		EntityID:                  "urn:example:sp",
		AssertionConsumerServices: []saml.IndexedEndpoint{{Binding: saml.HTTPPostBinding, Location: settingsACS}},
	})
	require.NoError(t, err)

	data, err := xml.Marshal(metadata)
	require.NoError(t, err)

	for _, absent := range []string{"validUntil", "KeyDescriptor", "SingleLogoutService", "NameIDFormat", "AuthnRequestsSigned", "WantAssertionsSigned", "ResponseLocation"} {
		assert.NotContains(t, string(data), absent)
	}

	_, err = ParseServiceProviderMetadata(data)
	require.NoError(t, err)
}

func TestNewServiceProviderMetadataLeavesInsecureEndpointsToTheIdentityProvider(t *testing.T) {
	metadata, err := saml.NewServiceProviderMetadata(saml.ServiceProviderSettings{
		EntityID:                  settingsEntityID,
		AssertionConsumerServices: []saml.IndexedEndpoint{{Binding: saml.HTTPPostBinding, Location: "http://sp.example.com/acs"}},
	})
	require.NoError(t, err)

	idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}
	require.Error(t, idp.CheckServiceProviderMetadata(t.Context(), metadata, testNow()))

	idpConfig(idp).AllowInsecureServiceProviderEndpoints = true
	require.NoError(t, idp.CheckServiceProviderMetadata(t.Context(), metadata, testNow()))
}
