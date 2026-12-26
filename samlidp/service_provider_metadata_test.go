// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
)

func TestCurrentMetadataNil(t *testing.T) {
	assert.True(t, (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).CurrentMetadata(context.Background(), nil, time.Now()) == nil)
}

func TestCurrentMetadata(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)
	before, after := now.Add(-timeutil.DefaultMaxClockSkew), now.Add(-timeutil.DefaultMaxClockSkew+time.Second)

	descriptor := func(validUntil *time.Time, acs string) saml.SPSSODescriptor {
		d := saml.SPSSODescriptor{AssertionConsumerServices: []saml.IndexedEndpoint{{Binding: saml.HTTPPostBinding, Location: acs, Index: 1}}}
		if validUntil != nil {
			d.ValidUntil = saml.RelaxedTime{Time: *validUntil}
		}

		return d
	}

	zero := time.Time{}

	testCases := []struct {
		name            string
		haveEntity      time.Time
		haveDescriptors []saml.SPSSODescriptor
		expected        []string
	}{
		{name: "NoExpiry", haveDescriptors: []saml.SPSSODescriptor{descriptor(nil, "a")}, expected: []string{"a"}},
		{name: "EntityNotExpired", haveEntity: after, haveDescriptors: []saml.SPSSODescriptor{descriptor(nil, "a")}, expected: []string{"a"}},
		{name: "EntityExpired", haveEntity: before, haveDescriptors: []saml.SPSSODescriptor{descriptor(nil, "a")}},
		{name: "EntityExpiresNow", haveEntity: now, haveDescriptors: []saml.SPSSODescriptor{descriptor(nil, "a")}, expected: []string{"a"}},
		{name: "DescriptorExpired", haveDescriptors: []saml.SPSSODescriptor{descriptor(&before, "a")}},
		{name: "DescriptorExpiresNow", haveDescriptors: []saml.SPSSODescriptor{descriptor(&now, "a")}, expected: []string{"a"}},
		{name: "OneOfTwoExpired", haveDescriptors: []saml.SPSSODescriptor{descriptor(&before, "a"), descriptor(&after, "b")}, expected: []string{"b"}},
		{name: "ZeroTimeIsNone", haveDescriptors: []saml.SPSSODescriptor{descriptor(&zero, "a")}, expected: []string{"a"}},
		{name: "NoDescriptors"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata := &saml.EntityDescriptor{EntityID: "https://sp.example.com/metadata", ValidUntil: saml.RelaxedTime{Time: tc.haveEntity}, SPSSODescriptors: tc.haveDescriptors}
			original := len(metadata.SPSSODescriptors)

			current := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).CurrentMetadata(context.Background(), metadata, now)
			assert.Len(t, metadata.SPSSODescriptors, original)

			if tc.expected == nil {
				assert.Nil(t, current)
				return
			}

			require.NotNil(t, current)

			var locations []string
			for _, d := range current.SPSSODescriptors {
				locations = append(locations, d.AssertionConsumerServices[0].Location)
			}

			assert.Equal(t, locations, tc.expected)
		})
	}
}

func TestParseServiceProviderMetadata(t *testing.T) {
	good := "" +
		"<EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" validUntil=\"2013-03-10T00:32:19.104Z\" cacheDuration=\"PT1H\" entityID=\"http://localhost:5000/e087a985171710fb9fb30f30f41384f9/saml2/metadata/\">\n" +
		"</EntityDescriptor>"
	_, err := ParseServiceProviderMetadata([]byte(good))
	assert.NoError(t, err)

	bad := "" +
		"<EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" ::attr=\"foo\" validUntil=\"2013-03-10T00:32:19.104Z\" cacheDuration=\"PT1H\" entityID=\"http://localhost:5000/e087a985171710fb9fb30f30f41384f9/saml2/metadata/\">]]>\n" +
		"</EntityDescriptor>"
	_, err = ParseServiceProviderMetadata([]byte(bad))
	assert.NotNil(t, err)

	group := "<EntitiesDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\">" +
		"<EntityDescriptor entityID=\"idp\"><IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"></IDPSSODescriptor></EntityDescriptor>" +
		"<EntityDescriptor entityID=\"sp\"><SPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"></SPSSODescriptor></EntityDescriptor>" +
		"</EntitiesDescriptor>"
	metadata, err := ParseServiceProviderMetadata([]byte(group))
	require.NoError(t, err)
	assert.Equal(t, metadata.EntityID, "sp")

	none := "<EntitiesDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\">" +
		"<EntityDescriptor entityID=\"idp\"><IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"></IDPSSODescriptor></EntityDescriptor>" +
		"</EntitiesDescriptor>"
	_, err = ParseServiceProviderMetadata([]byte(none))
	assert.EqualError(t, err, "metadata contained no service provider metadata")
}

func TestParseServiceProviderMetadataGroupValidUntil(t *testing.T) {
	early, late := "2020-01-01T00:00:00Z", "2030-01-01T00:00:00Z"

	testCases := []struct {
		name                    string
		group, entity, expected string
	}{
		{"GroupEarlier", early, late, early},
		{"GroupLater", late, early, early},
		{"GroupAbsent", "", early, early},
		{"EntityAbsent", early, "", early},
		{"Neither", "", "", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			attr := func(v string) string {
				if v == "" {
					return ""
				}

				return fmt.Sprintf(" validUntil=%q", v)
			}
			data := fmt.Sprintf("<EntitiesDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\"%s>"+
				"<EntityDescriptor entityID=\"sp\"%s><SPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"></SPSSODescriptor></EntityDescriptor>"+
				"</EntitiesDescriptor>", attr(tc.group), attr(tc.entity))

			metadata, err := ParseServiceProviderMetadata([]byte(data))
			require.NoError(t, err)

			if tc.expected == "" {
				assert.True(t, metadata.ValidUntil.IsZero())
				return
			}

			expected, err := time.Parse(time.RFC3339, tc.expected)
			require.NoError(t, err)
			assert.True(t, metadata.ValidUntil.Equal(expected), metadata.ValidUntil)
		})
	}
}

func TestCheckServiceProviderMetadata(t *testing.T) {
	now := time.Date(2015, 12, 1, 1, 57, 9, 0, time.UTC)
	before, after := now.Add(-timeutil.DefaultMaxClockSkew), now.Add(-timeutil.DefaultMaxClockSkew+time.Second)

	descriptor := func(validUntil *time.Time, acs string) saml.SPSSODescriptor {
		d := saml.SPSSODescriptor{AssertionConsumerServices: []saml.IndexedEndpoint{{Binding: saml.HTTPPostBinding, Location: acs, Index: 1}}}
		if validUntil != nil {
			d.ValidUntil = saml.RelaxedTime{Time: *validUntil}
		}

		return d
	}

	withUse := func(use string) saml.SPSSODescriptor {
		d := descriptor(nil, "https://sp.example.com/acs")
		d.KeyDescriptors = []saml.KeyDescriptor{{Use: use}}

		return d
	}

	testCases := []struct {
		name                string
		haveInsecure        bool
		haveEntity          time.Time
		haveDescriptors     []saml.SPSSODescriptor
		expected            string
		expectedInsecureErr bool
	}{
		{name: "HTTPS", haveDescriptors: []saml.SPSSODescriptor{descriptor(nil, "https://sp.example.com/acs")}},
		{name: "UnrecognizedKeyUse", haveDescriptors: []saml.SPSSODescriptor{withUse("other")}, expected: "other"},
		{name: "KeyUseBoth", haveDescriptors: []saml.SPSSODescriptor{withUse("both")}, expected: "both"},
		{name: "KeyUseOfOtherCase", haveDescriptors: []saml.SPSSODescriptor{withUse("Encryption")}, expected: "Encryption"},
		{name: "EncryptionKeyUse", haveDescriptors: []saml.SPSSODescriptor{withUse("encryption")}},
		{name: "SigningKeyUse", haveDescriptors: []saml.SPSSODescriptor{withUse("signing")}},
		{name: "KeyWithoutUse", haveDescriptors: []saml.SPSSODescriptor{withUse("")}},
		{name: "NoDescriptors", expected: "no service provider metadata"},
		{name: "Expired", haveEntity: before, haveDescriptors: []saml.SPSSODescriptor{descriptor(nil, "https://sp.example.com/acs")}, expected: "expired"},
		{name: "HTTPOnly", haveDescriptors: []saml.SPSSODescriptor{descriptor(nil, "http://sp.example.com/acs")}, expectedInsecureErr: true},
		{name: "HTTPSOnlyInExpired", haveDescriptors: []saml.SPSSODescriptor{descriptor(&before, "https://sp.example.com/acs")}, expected: "expired"},
		{name: "HTTPInExpired", haveDescriptors: []saml.SPSSODescriptor{descriptor(&before, "http://sp.example.com/acs"), descriptor(&after, "https://sp.example.com/acs")}},
		{name: "LoopbackHTTP", haveDescriptors: []saml.SPSSODescriptor{descriptor(nil, "http://localhost:8080/acs")}},
		{name: "InsecureAllowed", haveInsecure: true, haveDescriptors: []saml.SPSSODescriptor{descriptor(nil, "http://sp.example.com/acs")}},
		{name: "NoPostACS", haveDescriptors: []saml.SPSSODescriptor{{AssertionConsumerServices: []saml.IndexedEndpoint{{Binding: saml.HTTPArtifactBinding, Location: "http://sp.example.com/acs"}}}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, AllowInsecureServiceProviderEndpoints: tc.haveInsecure}}
			metadata := &saml.EntityDescriptor{ValidUntil: saml.RelaxedTime{Time: tc.haveEntity}, SPSSODescriptors: tc.haveDescriptors}

			err := idp.CheckServiceProviderMetadata(context.Background(), metadata, now)

			switch {
			case tc.expectedInsecureErr:
				assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint), err)
			case tc.expected != "":
				assert.NotNil(t, err)

				if err != nil {
					assert.Contains(t, err.Error(), tc.expected)
				}
			default:
				require.NoError(t, err)
			}
		})
	}
}
