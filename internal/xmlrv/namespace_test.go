package xmlrv

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidateNamespaceDeclarations(t *testing.T) {
	testCases := []struct {
		name string
		have string
		ok   bool
	}{
		{"ShouldAcceptPrefix", `<a xmlns:x="urn:x"/>`, true},
		{"ShouldAcceptUndeclaringDefault", `<a xmlns="urn:a"><b xmlns=""/></a>`, true},
		{"ShouldAcceptXMLPrefixWithItsNamespace", `<a xmlns:xml="http://www.w3.org/XML/1998/namespace"/>`, true},
		{"ShouldRefusePrefixWithoutNamespace", `<a xmlns:x="" x:ID="b"/>`, false},
		{"ShouldRefusePrefixWithoutNamespaceWithin", `<a xmlns:x="urn:x"><b xmlns:x=""/></a>`, false},
		{"ShouldRefuseXMLPrefixWithAnotherNamespace", `<a xmlns:xml="urn:x"/>`, false},
		{"ShouldRefuseXMLNSPrefix", `<a xmlns:xmlns="urn:x"/>`, false},
		{"ShouldRefuseXMLNSPrefixWithItsNamespace", `<a xmlns:xmlns="http://www.w3.org/2000/xmlns/"/>`, false},
		{"ShouldRefuseNamespaceOfXMLForAnotherPrefix", `<a xmlns:x="http://www.w3.org/XML/1998/namespace"/>`, false},
		{"ShouldRefuseNamespaceOfXMLAsDefault", `<a xmlns="http://www.w3.org/XML/1998/namespace"/>`, false},
		{"ShouldRefuseNamespaceOfXMLNSForAnotherPrefix", `<a xmlns:x="http://www.w3.org/2000/xmlns/"/>`, false},
		{"ShouldRefuseNamespaceOfXMLNSAsDefault", `<a xmlns="http://www.w3.org/2000/xmlns/"/>`, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate([]byte(tc.have))

			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, ErrNamespaceDeclaration)
			}
		})
	}
}
