package saml

import (
	"encoding/json"
	"encoding/xml"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// entityMetadata returns an EntityDescriptor with the attributes and the content.
func entityMetadata(attributes, content string) string {
	return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com" ` + attributes + `>` + content + `</md:EntityDescriptor>`
}

func spRole(attributes, content string) string {
	return `<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" ` + attributes + `>` + content + `</md:SPSSODescriptor>`
}

func parseEntity(t *testing.T, data string) *EntityDescriptor {
	t.Helper()

	metadata := &EntityDescriptor{}
	require.NoError(t, xml.Unmarshal([]byte(data), metadata))

	return metadata
}

// roundTripEntity returns metadata marshalled, and what that is parsed as.
func roundTripEntity(t *testing.T, metadata *EntityDescriptor) (string, *EntityDescriptor) {
	t.Helper()

	buf, err := xml.Marshal(metadata)
	require.NoError(t, err)

	return string(buf), parseEntity(t, string(buf))
}

// XML Schema gives durations no upper limit, so one that a Duration can't hold is valid, and is read as the longest
// it can.
func TestDurationLimits(t *testing.T) {
	for in, expected := range map[string]time.Duration{
		"P292Y":                        292 * 365 * 24 * time.Hour,
		"P293Y":                        math.MaxInt64,
		"P300Y":                        math.MaxInt64,
		"-P300Y":                       math.MinInt64,
		"P99999999999999999999999Y":    math.MaxInt64,
		"PT99999999999S":               math.MaxInt64,
		"PT99999999999999999999999.5S": math.MaxInt64,
		"P292Y300D":                    math.MaxInt64,
		"PT2562047H47M16.854775807S":   math.MaxInt64,
		"PT2562047H47M16.854775808S":   math.MaxInt64,
		"-PT2562047H47M16.854775808S":  math.MinInt64,
		"PT1.005S":                     time.Second + 5*time.Millisecond,
		"PT0.9999999999S":              999999999 * time.Nanosecond,
	} {
		t.Run(in, func(t *testing.T) {
			var actual Duration

			require.NoError(t, actual.UnmarshalText([]byte(in)))
			assert.Equal(t, expected, time.Duration(actual))
		})
	}

	for _, value := range []time.Duration{math.MaxInt64, math.MinInt64, math.MinInt64 + 1, -time.Nanosecond} {
		text, err := Duration(value).MarshalText()
		require.NoError(t, err)

		var actual Duration

		require.NoError(t, actual.UnmarshalText(text), "%s", text)
		assert.Equal(t, value, time.Duration(actual), "%s", text)
	}
}

// The lexical form of the cacheDuration of a role is kept whatever its size, but for the white space around it.
func TestRoleCacheDurationLexicalForm(t *testing.T) {
	metadata := parseEntity(t, entityMetadata("", spRole(`cacheDuration=" P300Y "`, "")))
	assert.Equal(t, XSDDuration("P300Y"), metadata.SPSSODescriptors[0].CacheDuration)
}

// The time of a validUntil is read the same wherever it is: with any zone or none, and with white space around it.
func TestMetadataValidUntilForms(t *testing.T) {
	expected := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

	for _, value := range []string{"2030-01-02T03:04:05Z", "2030-01-02T03:04:05", "2030-01-02T04:04:05+01:00", " 2030-01-02T03:04:05Z\n"} {
		t.Run(value, func(t *testing.T) {
			attr := `validUntil="` + value + `"`

			metadata := parseEntity(t, entityMetadata(attr, spRole(attr, "")+
				`<md:AffiliationDescriptor affiliationOwnerID="https://sp.example.com" `+attr+`><md:AffiliateMember>https://sp.example.com</md:AffiliateMember></md:AffiliationDescriptor>`))

			assert.True(t, expected.Equal(metadata.ValidUntil))
			require.NotNil(t, metadata.SPSSODescriptors[0].ValidUntil)
			assert.True(t, expected.Equal(time.Time(*metadata.SPSSODescriptors[0].ValidUntil)))
			require.NotNil(t, metadata.AffiliationDescriptor.ValidUntil)
			assert.True(t, expected.Equal(time.Time(*metadata.AffiliationDescriptor.ValidUntil)))

			// SAMLCore §1.3.3: times are written in UTC.
			out, _ := roundTripEntity(t, metadata)
			assert.Equal(t, 3, strings.Count(out, `validUntil="2030-01-02T03:04:05Z"`), out)
		})
	}

	assert.Error(t, xml.Unmarshal([]byte(entityMetadata("", spRole(`validUntil="tomorrow"`, ""))), &EntityDescriptor{}))
}

// A validUntil, cacheDuration or ID that isn't set is left out, and not written as a value that says something else:
// metadata with a validUntil in the year 1 has expired.
func TestMetadataOmitsUnsetAttributes(t *testing.T) {
	metadata := &EntityDescriptor{
		EntityID:              "https://affiliation.example.com",
		SPSSODescriptors:      []SPSSODescriptor{{}},
		AffiliationDescriptor: &AffiliationDescriptor{AffiliationOwnerID: "https://sp.example.com"},
	}

	out, parsed := roundTripEntity(t, metadata)
	assert.NotContains(t, out, "validUntil")
	assert.NotContains(t, out, "cacheDuration")
	assert.NotContains(t, out, " ID=")
	assert.True(t, parsed.ValidUntil.IsZero())
	assert.NotNil(t, (&IdentityProvider{}).CurrentMetadata(parsed, time.Now()))

	// Nor is one in JSON.
	buf, err := json.Marshal(metadata)
	require.NoError(t, err)

	var decoded EntityDescriptor

	require.NoError(t, json.Unmarshal(buf, &decoded))
	assert.Nil(t, decoded.SPSSODescriptors[0].ValidUntil)
	assert.Nil(t, decoded.AffiliationDescriptor.ValidUntil)
}

// The Binding, Location and ResponseLocation of an endpoint have the anyURI type of XML Schema, whose white space is
// collapsed, so that around a value isn't part of it.
func TestEndpointWhiteSpace(t *testing.T) {
	metadata := parseEntity(t, entityMetadata("", spRole("",
		`<md:SingleLogoutService Binding=" `+HTTPPostBinding+` " Location=" https://sp.example.com/slo" ResponseLocation="https://sp.example.com/slo-response "/>`+
			`<md:AssertionConsumerService index=" 1 " Binding="`+HTTPPostBinding+` " Location=" https://sp.example.com/acs&#10;" ResponseLocation=" https://sp.example.com/acs-response"/>`)))

	role := metadata.SPSSODescriptors[0]
	assert.Equal(t, Endpoint{Binding: HTTPPostBinding, Location: "https://sp.example.com/slo", ResponseLocation: "https://sp.example.com/slo-response"}, role.SingleLogoutServices[0])

	responseLocation := "https://sp.example.com/acs-response"
	assert.Equal(t, IndexedEndpoint{Binding: HTTPPostBinding, Location: "https://sp.example.com/acs", ResponseLocation: &responseLocation, Index: 1}, role.AssertionConsumerServices[0])
}

// SAMLMeta §2.2.3 and §2.4.4.1: the index is required, and an unsigned short.
func TestMetadataIndexIsRequired(t *testing.T) {
	for attribute, valid := range map[string]bool{
		``:                            false,
		`index=""`:                    false,
		`index="-1"`:                  false,
		`index="65536"`:               false,
		`index="one"`:                 false,
		`xmlns:x="urn:x" x:index="1"`: false,
		`index="0"`:                   true,
		`index="65535"`:               true,
	} {
		for element, data := range map[string]string{
			"AssertionConsumerService":  `<md:AssertionConsumerService ` + attribute + ` Binding="` + HTTPPostBinding + `" Location="https://sp.example.com/acs"/>`,
			"AttributeConsumingService": `<md:AttributeConsumingService ` + attribute + `><md:ServiceName xml:lang="en">A</md:ServiceName></md:AttributeConsumingService>`,
		} {
			t.Run(element+" "+attribute, func(t *testing.T) {
				err := xml.Unmarshal([]byte(entityMetadata("", spRole("", data))), &EntityDescriptor{})
				if valid {
					require.NoError(t, err)

					return
				}

				require.Error(t, err)
			})
		}
	}
}

// SAMLMeta §2.3.2.3: the namespace of an AdditionalMetadataLocation is required.
func TestAdditionalMetadataLocationNamespace(t *testing.T) {
	metadata := parseEntity(t, entityMetadata("", spRole("", "")+
		`<md:AdditionalMetadataLocation namespace="urn:example:a">https://sp.example.com/a</md:AdditionalMetadataLocation>`+
		`<md:AdditionalMetadataLocation namespace="urn:example:b">
			https://sp.example.com/b
		</md:AdditionalMetadataLocation>`))

	expected := []AdditionalMetadataLocation{
		{Namespace: "urn:example:a", Location: "https://sp.example.com/a"},
		{Namespace: "urn:example:b", Location: "https://sp.example.com/b"},
	}
	assert.Equal(t, expected, metadata.AdditionalMetadataLocations)

	_, parsed := roundTripEntity(t, metadata)
	assert.Equal(t, expected, parsed.AdditionalMetadataLocations)
}

// SAMLMeta §2.4.1: the type of a RoleDescriptor is abstract, so the element must say which type extends it, with an
// xsi:type whose prefix may be declared by any element around it.
func TestRoleDescriptorType(t *testing.T) {
	const (
		xsi  = `xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"`
		role = `protocolSupportEnumeration="urn:example:protocol" errorURL="https://sp.example.com/error"`
	)

	expected := xml.Name{Space: "urn:example:role", Local: "ServiceType"}

	entity := func(attributes, roleAttributes string) string {
		return entityMetadata(attributes, `<md:RoleDescriptor `+role+` `+roleAttributes+`/>`)
	}

	for name, data := range map[string]string{
		"declared on the role":       entity("", xsi+` xmlns:r="urn:example:role" xsi:type="r:ServiceType"`),
		"declared on the entity":     entity(xsi+` xmlns:r="urn:example:role"`, `xsi:type=" r:ServiceType "`),
		"redeclared on the role":     entity(xsi+` xmlns:r="urn:example:other"`, `xmlns:r="urn:example:role" xsi:type="r:ServiceType"`),
		"default namespace":          entity(xsi, `xmlns="urn:example:role" xsi:type="ServiceType"`),
		"default namespace, outside": entity(xsi+` xmlns="urn:example:role"`, `xsi:type="ServiceType"`),
	} {
		t.Run(name, func(t *testing.T) {
			metadata := parseEntity(t, data)
			require.Len(t, metadata.RoleDescriptors, 1)
			assert.Equal(t, expected, metadata.RoleDescriptors[0].Type)

			_, parsed := roundTripEntity(t, metadata)
			require.Len(t, parsed.RoleDescriptors, 1)
			assert.Equal(t, expected, parsed.RoleDescriptors[0].Type)
			assert.Equal(t, "https://sp.example.com/error", parsed.RoleDescriptors[0].ErrorURL)
		})
	}

	t.Run("declared on a group", func(t *testing.T) {
		var group EntitiesDescriptor

		require.NoError(t, xml.Unmarshal([]byte(`<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" `+xsi+` xmlns:r="urn:example:role"><EntitiesDescriptor>`+
			entity("", `xsi:type="r:ServiceType"`)+`</EntitiesDescriptor></EntitiesDescriptor>`), &group))
		assert.Equal(t, expected, group.EntitiesDescriptors[0].EntityDescriptors[0].RoleDescriptors[0].Type)
	})

	t.Run("undeclared prefix", func(t *testing.T) {
		metadata := parseEntity(t, entity(xsi, `xsi:type="r:ServiceType"`))
		assert.Equal(t, xml.Name{}, metadata.RoleDescriptors[0].Type)
	})

	t.Run("none", func(t *testing.T) {
		out, parsed := roundTripEntity(t, parseEntity(t, entity("", "")))
		assert.NotContains(t, out, "type=")
		assert.Equal(t, xml.Name{}, parsed.RoleDescriptors[0].Type)
	})
}
