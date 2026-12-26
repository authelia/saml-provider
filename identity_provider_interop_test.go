// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttributeValueOmitsEmptyType(t *testing.T) {
	assert.True(t, (&AttributeValue{Value: "a"}).Element().SelectAttr("xsi:type") == nil)
	assert.Equal(t, "xs:string", (&AttributeValue{Type: "xs:string", Value: "a"}).Element().SelectAttrValue("xsi:type", ""))
}

func TestCacheDurationPreservesLexicalForm(t *testing.T) {
	for _, value := range []string{"P1M", "P1Y2M3DT4H5M6.5S", "-P1D", "PT0S", "PT1H"} {
		doc := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp">` +
			`<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" cacheDuration="` + value + `"/>` +
			`<AffiliationDescriptor affiliationOwnerID="https://sp" cacheDuration="` + value + `"/>` +
			`</EntityDescriptor>`

		metadata := EntityDescriptor{}
		require.NoError(t, xml.Unmarshal([]byte(doc), &metadata))
		require.Len(t, metadata.SPSSODescriptors, 1)
		assert.Equal(t, XSDDuration(value), metadata.SPSSODescriptors[0].CacheDuration)
		require.True(t, metadata.AffiliationDescriptor != nil && metadata.AffiliationDescriptor.CacheDuration != "")
		assert.Equal(t, XSDDuration(value), metadata.AffiliationDescriptor.CacheDuration)

		buf, err := xml.Marshal(metadata)
		require.NoError(t, err)
		assert.Equal(t, 2, strings.Count(string(buf), `cacheDuration="`+value+`"`), string(buf))
	}
}

func TestCacheDurationAbsentIsOmitted(t *testing.T) {
	const doc = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp">` +
		`<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>` +
		`<AffiliationDescriptor affiliationOwnerID="https://sp"/>` +
		`</EntityDescriptor>`

	metadata := EntityDescriptor{}
	require.NoError(t, xml.Unmarshal([]byte(doc), &metadata))
	assert.Empty(t, metadata.AffiliationDescriptor.CacheDuration)

	buf, err := xml.Marshal(metadata)
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(buf), `cacheDuration`), string(buf))

	empty := XSDDuration("")
	buf, err = xml.Marshal(AffiliationDescriptor{CacheDuration: empty})
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(buf), `cacheDuration`), string(buf))
}

func TestCacheDurationRejectsInvalidValue(t *testing.T) {
	for _, value := range []string{"", "1h", "P", "PT1 H"} {
		doc := `<AffiliationDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" affiliationOwnerID="https://sp" cacheDuration="` + value + `"/>`
		assert.True(t, xml.Unmarshal([]byte(doc), &AffiliationDescriptor{}) != nil, value)
	}

	var duration XSDDuration
	assert.True(t, json.Unmarshal([]byte(`"1h"`), &duration) != nil)
	assert.True(t, json.Unmarshal([]byte(`true`), &duration) != nil)
	assert.True(t, json.Unmarshal([]byte(`3600000000000`), &duration) != nil)
}

func TestCacheDurationJSON(t *testing.T) {
	metadata := EntityDescriptor{}
	require.NoError(t, json.Unmarshal([]byte(`{"SPSSODescriptors":[{"CacheDuration":"PT1H"}],"AffiliationDescriptor":{"CacheDuration":"PT2H"}}`), &metadata))
	assert.Equal(t, XSDDuration("PT1H"), metadata.SPSSODescriptors[0].CacheDuration)
	assert.Equal(t, XSDDuration("PT2H"), metadata.AffiliationDescriptor.CacheDuration)

	unset := EntityDescriptor{}
	require.NoError(t, json.Unmarshal([]byte(`{"SPSSODescriptors":[{"CacheDuration":""}]}`), &unset))
	buf, err := xml.Marshal(unset)
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(buf), `cacheDuration`), "an unset duration must stay absent: %s", buf)

	month := XSDDuration("P1M")
	buf, err = json.Marshal(AffiliationDescriptor{CacheDuration: month})
	require.NoError(t, err)

	decoded := AffiliationDescriptor{}
	require.NoError(t, json.Unmarshal(buf, &decoded))
	assert.Equal(t, month, decoded.CacheDuration)

	buf, err = json.Marshal(AffiliationDescriptor{})
	require.NoError(t, err)

	decoded = AffiliationDescriptor{}
	require.NoError(t, json.Unmarshal(buf, &decoded))
	assert.Empty(t, decoded.CacheDuration)
}
