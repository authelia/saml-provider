package saml

import (
	"encoding/xml"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDEREncodedKeyValueRoundTrip(t *testing.T) {
	buf, err := xml.Marshal(KeyInfo{DEREncodedKeyValues: []string{"AAAA"}})
	require.NoError(t, err)
	assert.Equal(t, `<KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><DEREncodedKeyValue xmlns="http://www.w3.org/2009/xmldsig11#">AAAA</DEREncodedKeyValue></KeyInfo>`, string(buf))

	var keyInfo KeyInfo
	require.NoError(t, xml.Unmarshal(buf, &keyInfo))
	assert.Equal(t, []string{"AAAA"}, keyInfo.DEREncodedKeyValues)
}
