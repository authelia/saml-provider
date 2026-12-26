// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttributeClone(t *testing.T) {
	testCases := []struct {
		name string
		have Attribute
	}{
		{
			name: "ShouldCopyEmptyAttribute",
			have: Attribute{Name: "mail"},
		},
		{
			name: "ShouldCopyValues",
			have: Attribute{Name: "mail", Values: []AttributeValue{{Type: "xs:string", Value: "a@example.com"}}},
		},
		{
			name: "ShouldCopyNameIDOfValue",
			have: Attribute{Name: "eduPersonTargetedID", Values: []AttributeValue{{NameID: &NameID{Value: "abc"}}}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := tc.have.Clone()

			assert.Equal(t, tc.have, actual)

			for i := range actual.Values {
				actual.Values[i].Value = "changed"

				if actual.Values[i].NameID != nil {
					actual.Values[i].NameID.Value = "changed"

					assert.NotEqual(t, "changed", tc.have.Values[i].NameID.Value)
				}

				assert.NotEqual(t, "changed", tc.have.Values[i].Value)
			}
		})
	}
}

func TestMetadataExtensionIsEmpty(t *testing.T) {
	testCases := []struct {
		name     string
		have     interface{ IsEmpty() bool }
		expected bool
	}{
		{
			name:     "ShouldBeEmptyForNilUIInfo",
			have:     (*UIInfo)(nil),
			expected: true,
		},
		{
			name:     "ShouldBeEmptyForUIInfoWithoutValues",
			have:     &UIInfo{},
			expected: true,
		},
		{
			name: "ShouldNotBeEmptyForUIInfoWithDisplayName",
			have: &UIInfo{DisplayNames: []LocalizedName{{Lang: "en", Value: "Example"}}},
		},
		{
			name:     "ShouldBeEmptyForNilDiscoHints",
			have:     (*DiscoHints)(nil),
			expected: true,
		},
		{
			name:     "ShouldBeEmptyForDiscoHintsWithoutValues",
			have:     &DiscoHints{},
			expected: true,
		},
		{
			name: "ShouldNotBeEmptyForDiscoHintsWithDomain",
			have: &DiscoHints{DomainHints: []string{"example.com"}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.have.IsEmpty())
		})
	}
}

func TestSessionAuthnContextClass(t *testing.T) {
	testCases := []struct {
		name     string
		have     Session
		expected string
	}{
		{
			name:     "ShouldDefaultWithoutClassOrDeclaration",
			have:     Session{},
			expected: AuthnContextClassPasswordProtectedTransport,
		},
		{
			name:     "ShouldDefaultForBlankClassAndDeclaration",
			have:     Session{AuthnContextClassRef: " ", AuthnContextDeclRef: "\t"},
			expected: AuthnContextClassPasswordProtectedTransport,
		},
		{
			name:     "ShouldReturnClassWithoutWhiteSpace",
			have:     Session{AuthnContextClassRef: " urn:example:class "},
			expected: "urn:example:class",
		},
		{
			name:     "ShouldBeEmptyForDeclarationAlone",
			have:     Session{AuthnContextDeclRef: "urn:example:declaration"},
			expected: "",
		},
		{
			name:     "ShouldReturnClassWithDeclaration",
			have:     Session{AuthnContextClassRef: "urn:example:class", AuthnContextDeclRef: "urn:example:declaration"},
			expected: "urn:example:class",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.have.AuthnContextClass())
		})
	}
}

func TestEntityDescriptorWithRegistration(t *testing.T) {
	metadata := &EntityDescriptor{EntityID: "https://sp.example.com/metadata"}

	testCases := []struct {
		name     string
		have     RegisteredServiceProvider
		expected func(carrier *EntityDescriptor) RegisteredServiceProvider
	}{
		{
			name:     "ShouldReturnRegistration",
			have:     registeredProvider{metadata: metadata},
			expected: func(*EntityDescriptor) RegisteredServiceProvider { return registeredProvider{metadata: metadata} },
		},
		{
			name:     "ShouldReturnItselfWithoutRegistration",
			have:     nil,
			expected: func(carrier *EntityDescriptor) RegisteredServiceProvider { return carrier },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := metadata.WithRegistration(tc.have)

			assert.NotSame(t, metadata, actual)
			assert.Equal(t, metadata.EntityID, actual.EntityID)
			assert.Equal(t, tc.expected(actual), actual.Registration())
			assert.Same(t, metadata, metadata.Registration())
		})
	}
}

func TestParseIdentityProvidersMetadata(t *testing.T) {
	const (
		idp = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s"%s><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/></IDPSSODescriptor></EntityDescriptor>`
		sp  = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com"><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs" index="0"/></SPSSODescriptor></EntityDescriptor>`
	)

	entity := func(entityID, attrs string) string {
		return fmt.Sprintf(idp, entityID, attrs)
	}

	group := func(attrs string, children ...string) string {
		return `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"` + attrs + `>` + strings.Join(children, "") + `</EntitiesDescriptor>`
	}

	testCases := []struct {
		name       string
		have       string
		expected   []string
		validUntil []time.Time
		err        string
	}{
		{
			name:       "ShouldReturnEntity",
			have:       entity("https://idp.example.com", ""),
			expected:   []string{"https://idp.example.com"},
			validUntil: []time.Time{{}},
		},
		{
			name:       "ShouldReturnEntitiesOfGroupBeforeThoseOfGroupsWithin",
			have:       group("", group("", entity("https://b.example.com", "")), entity("https://a.example.com", ""), sp),
			expected:   []string{"https://a.example.com", "https://b.example.com"},
			validUntil: []time.Time{{}, {}},
		},
		{
			name: "ShouldGiveEntityEarliestValidUntil",
			have: group(` validUntil="2030-01-01T00:00:00Z"`,
				entity("https://a.example.com", ` validUntil="2031-01-01T00:00:00Z"`),
				entity("https://b.example.com", ` validUntil="2029-01-01T00:00:00Z"`)),
			expected: []string{"https://a.example.com", "https://b.example.com"},
			validUntil: []time.Time{
				time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
				time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC),
			},
		},
		{
			name:     "ShouldReturnNoneWithoutIdentityProvider",
			have:     group("", sp),
			expected: nil,
		},
		{
			name: "ShouldErrOnOtherRootElement",
			have: `<Other xmlns="urn:oasis:names:tc:SAML:2.0:metadata"/>`,
			err:  "expected element type <EntityDescriptor> or <EntitiesDescriptor> but have <Other>",
		},
		{
			name: "ShouldErrOnDocumentThatIsNotXML",
			have: "not xml",
			err:  "EOF",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := ParseIdentityProvidersMetadata([]byte(tc.have))
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			require.Len(t, actual, len(tc.expected))

			for i, entity := range actual {
				assert.Equal(t, tc.expected[i], entity.EntityID)
				assert.True(t, tc.validUntil[i].Equal(entity.ValidUntil.Time), "validUntil of %s is %s", entity.EntityID, entity.ValidUntil.Time)
			}
		})
	}
}

type registeredProvider struct {
	metadata *EntityDescriptor
}

func (p registeredProvider) GetEntityID() string {
	return p.metadata.EntityID
}

func (p registeredProvider) GetMetadata() *EntityDescriptor {
	return p.metadata
}
