// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
		have     ServiceProviderSettings
		expected string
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
			metadata, err := NewServiceProviderMetadata(tc.have)
			assert.Nil(t, metadata)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.expected)
		})
	}
}
