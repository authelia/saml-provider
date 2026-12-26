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

	for name, tc := range map[string]struct {
		entity      time.Time
		descriptors []saml.SPSSODescriptor
		locations   []string
	}{
		"no expiry":              {descriptors: []saml.SPSSODescriptor{descriptor(nil, "a")}, locations: []string{"a"}},
		"entity not expired":     {entity: after, descriptors: []saml.SPSSODescriptor{descriptor(nil, "a")}, locations: []string{"a"}},
		"entity expired":         {entity: before, descriptors: []saml.SPSSODescriptor{descriptor(nil, "a")}},
		"entity expires now":     {entity: now, descriptors: []saml.SPSSODescriptor{descriptor(nil, "a")}, locations: []string{"a"}},
		"descriptor expired":     {descriptors: []saml.SPSSODescriptor{descriptor(&before, "a")}},
		"descriptor expires now": {descriptors: []saml.SPSSODescriptor{descriptor(&now, "a")}, locations: []string{"a"}},
		"one of two expired":     {descriptors: []saml.SPSSODescriptor{descriptor(&before, "a"), descriptor(&after, "b")}, locations: []string{"b"}},
		"zero time is none":      {descriptors: []saml.SPSSODescriptor{descriptor(&zero, "a")}, locations: []string{"a"}},
		"no descriptors":         {},
	} {
		t.Run(name, func(t *testing.T) {
			metadata := &saml.EntityDescriptor{EntityID: "https://sp.example.com/metadata", ValidUntil: saml.RelaxedTime{Time: tc.entity}, SPSSODescriptors: tc.descriptors}
			original := len(metadata.SPSSODescriptors)

			current := (&Provider{Store: &Store{}, Config: &Config{Clock: testClock{}}}).CurrentMetadata(context.Background(), metadata, now)
			assert.Len(t, metadata.SPSSODescriptors, original)

			if tc.locations == nil {
				assert.Nil(t, current)
				return
			}

			require.NotNil(t, current)

			var locations []string
			for _, d := range current.SPSSODescriptors {
				locations = append(locations, d.AssertionConsumerServices[0].Location)
			}

			assert.Equal(t, locations, tc.locations)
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

	for name, tc := range map[string]struct {
		group, entity, expected string
	}{
		"group earlier": {early, late, early},
		"group later":   {late, early, early},
		"group absent":  {"", early, early},
		"entity absent": {early, "", early},
		"neither":       {"", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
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

	for name, tc := range map[string]struct {
		insecure    bool
		entity      time.Time
		descriptors []saml.SPSSODescriptor
		err         string
		insecureErr bool
	}{
		"https":                 {descriptors: []saml.SPSSODescriptor{descriptor(nil, "https://sp.example.com/acs")}},
		"unrecognized key use":  {descriptors: []saml.SPSSODescriptor{withUse("other")}, err: "other"},
		"key use both":          {descriptors: []saml.SPSSODescriptor{withUse("both")}, err: "both"},
		"key use of other case": {descriptors: []saml.SPSSODescriptor{withUse("Encryption")}, err: "Encryption"},
		"encryption key use":    {descriptors: []saml.SPSSODescriptor{withUse("encryption")}},
		"signing key use":       {descriptors: []saml.SPSSODescriptor{withUse("signing")}},
		"key without use":       {descriptors: []saml.SPSSODescriptor{withUse("")}},
		"no descriptors":        {err: "no service provider metadata"},
		"expired":               {entity: before, descriptors: []saml.SPSSODescriptor{descriptor(nil, "https://sp.example.com/acs")}, err: "expired"},
		"http only":             {descriptors: []saml.SPSSODescriptor{descriptor(nil, "http://sp.example.com/acs")}, insecureErr: true},
		"https only in expired": {descriptors: []saml.SPSSODescriptor{descriptor(&before, "https://sp.example.com/acs")}, err: "expired"},
		"http in expired":       {descriptors: []saml.SPSSODescriptor{descriptor(&before, "http://sp.example.com/acs"), descriptor(&after, "https://sp.example.com/acs")}},
		"loopback http":         {descriptors: []saml.SPSSODescriptor{descriptor(nil, "http://localhost:8080/acs")}},
		"insecure allowed":      {insecure: true, descriptors: []saml.SPSSODescriptor{descriptor(nil, "http://sp.example.com/acs")}},
		"no post acs":           {descriptors: []saml.SPSSODescriptor{{AssertionConsumerServices: []saml.IndexedEndpoint{{Binding: saml.HTTPArtifactBinding, Location: "http://sp.example.com/acs"}}}}},
	} {
		t.Run(name, func(t *testing.T) {
			idp := &Provider{Store: &Store{}, Config: &Config{Clock: testClock{}, AllowInsecureServiceProviderEndpoints: tc.insecure}}
			metadata := &saml.EntityDescriptor{ValidUntil: saml.RelaxedTime{Time: tc.entity}, SPSSODescriptors: tc.descriptors}

			err := idp.CheckServiceProviderMetadata(context.Background(), metadata, now)
			switch {
			case tc.insecureErr:
				assert.True(t, errors.Is(err, saml.ErrInsecureEndpoint), err)
			case tc.err != "":
				assert.NotNil(t, err)

				if err != nil {
					assert.Contains(t, err.Error(), tc.err)
				}
			default:
				require.NoError(t, err)
			}
		})
	}
}
