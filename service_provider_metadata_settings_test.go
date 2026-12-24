// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto/x509"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewServiceProviderMetadataRoundTripsThroughTheParser(t *testing.T) {
	_, signing := newRolloverTestRSAKey(t)
	_, encryption := newRolloverTestRSAKey(t)

	metadata, err := NewServiceProviderMetadata(ServiceProviderSettings{
		EntityID: settingsEntityID,
		AssertionConsumerServices: []IndexedEndpoint{
			{Binding: HTTPPostBinding, Location: " " + settingsACS + " ", Index: 0},
			{Binding: HTTPArtifactBinding, Location: settingsACS, Index: 1, IsDefault: new(true)},
		},
		SingleLogoutServices:   []Endpoint{{Binding: HTTPRedirectBinding, Location: settingsSLO, ResponseLocation: settingsSLO + "/response"}},
		SigningCertificates:    []*x509.Certificate{signing},
		EncryptionCertificates: []*x509.Certificate{encryption},
		NameIDFormats:          []NameIDFormat{PersistentNameIDFormat},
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
	assert.Equal(t, descriptor.AssertionConsumerServices[1].Binding, HTTPArtifactBinding)
	assert.Equal(t, *descriptor.AssertionConsumerServices[1].IsDefault, true)
	assert.Equal(t, descriptor.SingleLogoutServices, []Endpoint{{Binding: HTTPRedirectBinding, Location: settingsSLO, ResponseLocation: settingsSLO + "/response"}})
	assert.Equal(t, descriptor.NameIDFormats, []NameIDFormat{PersistentNameIDFormat})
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

	idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}
	require.NoError(t, idp.CheckServiceProviderMetadata(t.Context(), metadata, testNow()))
	require.NoError(t, idp.CheckServiceProviderMetadata(t.Context(), parsed, testNow()))
}

func TestNewServiceProviderMetadataLeavesOptionalPartsOut(t *testing.T) {
	metadata, err := NewServiceProviderMetadata(ServiceProviderSettings{
		EntityID:                  "urn:example:sp",
		AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: settingsACS}},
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

func TestNewServiceProviderMetadataDoesNotShareTheSettings(t *testing.T) {
	responseLocation := settingsACS + "/response"
	settings := ServiceProviderSettings{
		EntityID:                  settingsEntityID,
		AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: settingsACS, ResponseLocation: &responseLocation, IsDefault: new(true)}},
		NameIDFormats:             []NameIDFormat{EmailAddressNameIDFormat},
		WantAssertionsSigned:      new(true),
	}

	metadata, err := NewServiceProviderMetadata(settings)
	require.NoError(t, err)

	*settings.AssertionConsumerServices[0].IsDefault = false
	*settings.WantAssertionsSigned = false
	responseLocation = "https://other.example.com/"
	settings.NameIDFormats[0] = TransientNameIDFormat

	descriptor := metadata.SPSSODescriptors[0]
	assert.Equal(t, *descriptor.AssertionConsumerServices[0].IsDefault, true)
	assert.Equal(t, *descriptor.AssertionConsumerServices[0].ResponseLocation, settingsACS+"/response")
	assert.Equal(t, *descriptor.WantAssertionsSigned, true)
	assert.Equal(t, descriptor.NameIDFormats, []NameIDFormat{EmailAddressNameIDFormat})
}

func TestNewServiceProviderMetadataRefusesSettingsAParserWouldNotAccept(t *testing.T) {
	acs := []IndexedEndpoint{{Binding: HTTPPostBinding, Location: settingsACS}}

	testCases := []struct {
		name     string
		settings ServiceProviderSettings
		err      string
	}{
		{"EmptyEntityID", ServiceProviderSettings{AssertionConsumerServices: acs}, "the entity ID is empty"},
		{"RelativeEntityID", ServiceProviderSettings{EntityID: "sp", AssertionConsumerServices: acs}, `the entity ID "sp" is not an absolute URI`},
		{"EntityIDWithSpace", ServiceProviderSettings{EntityID: "https://sp.example.com/a b", AssertionConsumerServices: acs}, "contains white space"},
		{"EntityIDTooLong", ServiceProviderSettings{EntityID: "https://sp.example.com/" + strings.Repeat("a", 1002), AssertionConsumerServices: acs}, "longer than 1024 characters"},
		{"NoAssertionConsumerService", ServiceProviderSettings{EntityID: settingsEntityID}, "at least one assertion consumer service"},
		{"UnknownBinding", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: []IndexedEndpoint{{Binding: "urn:example:binding", Location: settingsACS}}}, `assertion consumer service 0: the binding "urn:example:binding"`},
		{"LocationScheme", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: "ftp://sp.example.com/acs"}}}, `invalid url scheme "ftp"`},
		{"LocationWithoutHost", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: "https:///acs"}}}, "has no host"},
		{"LocationWithOnlyPort", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: "https://:443/acs"}}}, "has no host"},
		{"EmptyIndexedResponseLocation", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: settingsACS, ResponseLocation: new("")}}}, "assertion consumer service 0: response location"},
		{"NegativeIndex", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: settingsACS, Index: -1}}}, "the index -1 is not an unsigned short"},
		{"IndexTooLarge", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: settingsACS, Index: 65536}}}, "the index 65536 is not an unsigned short"},
		{"DuplicateIndex", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: settingsACS, Index: 1}, {Binding: HTTPArtifactBinding, Location: settingsACS, Index: 1}}}, "assertion consumer service 1: the index 1 is used"},
		{"ResponseLocation", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: acs, SingleLogoutServices: []Endpoint{{Binding: HTTPRedirectBinding, Location: settingsSLO, ResponseLocation: "mailto:a@example.com"}}}, "single logout service 0: response location"},
		{"MissingSigningCertificate", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: acs, SigningCertificates: []*x509.Certificate{nil}}, "signing certificate 0 is missing"},
		{"EmptyEncryptionCertificate", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: acs, EncryptionCertificates: []*x509.Certificate{{}}}, "encryption certificate 0 is missing"},
		{"SignedRequestsWithoutKey", ServiceProviderSettings{EntityID: settingsEntityID, AssertionConsumerServices: acs, AuthnRequestsSigned: new(true)}, "no signing certificate"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata, err := NewServiceProviderMetadata(tc.settings)
			assert.Nil(t, metadata)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
		})
	}
}

func TestNewServiceProviderMetadataLeavesInsecureEndpointsToTheIdentityProvider(t *testing.T) {
	metadata, err := NewServiceProviderMetadata(ServiceProviderSettings{
		EntityID:                  settingsEntityID,
		AssertionConsumerServices: []IndexedEndpoint{{Binding: HTTPPostBinding, Location: "http://sp.example.com/acs"}},
	})
	require.NoError(t, err)

	idp := &IdentityProvider{Store: &IdentityProviderStore{}, Config: &IdentityProviderConfig{Clock: testClock{}}}
	require.Error(t, idp.CheckServiceProviderMetadata(t.Context(), metadata, testNow()))

	idpConfig(idp).AllowInsecureServiceProviderEndpoints = true
	require.NoError(t, idp.CheckServiceProviderMetadata(t.Context(), metadata, testNow()))
}
