// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRoleDescriptorTypeDeclaration(t *testing.T) {
	const role = `<RoleDescriptor xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" protocolSupportEnumeration="p" %s/>`

	testCases := []struct {
		name     string
		have     string
		expected xml.Name
	}{
		{name: "OnTheRole", have: `xmlns:a="urn:role" xsi:type="a:T"`, expected: xml.Name{Space: "urn:role", Local: "T"}},
		{name: "OnTheEntity", have: `xsi:type="a:T"`, expected: xml.Name{Space: "urn:entity", Local: "T"}},
		{name: "OnTheGroup", have: `xsi:type="b:T"`, expected: xml.Name{Space: "urn:group", Local: "T"}},
		{name: "Default", have: `xsi:type="T"`, expected: xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:metadata", Local: "T"}},
		{name: "Undeclared", have: `xsi:type="c:T"`},
		{name: "DeclaredTwice", have: `xmlns:a="urn:first" xmlns:a="urn:second" xsi:type="a:T"`, expected: xml.Name{Space: "urn:first", Local: "T"}},
		{name: "DefaultDeclaredTwice", have: `xmlns="urn:first" xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xsi:type="T"`, expected: xml.Name{Space: "urn:first", Local: "T"}},
		{name: "AttributeOfThatName", have: `xsi:type="d:T"`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var group EntitiesDescriptor

			require.NoError(t, xml.Unmarshal([]byte(`<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:a="urn:group" xmlns:b="urn:group" d="urn:d">`+
				`<EntityDescriptor xmlns:a="urn:entity" entityID="https://idp.example.com">`+fmt.Sprintf(role, tc.have)+`</EntityDescriptor></EntitiesDescriptor>`), &group))
			assert.Equal(t, tc.expected, group.EntityDescriptors[0].RoleDescriptors[0].Type)
		})
	}
}

// Its time is proportional to the size of the metadata.
func BenchmarkRoleDescriptorType(b *testing.B) {
	for _, n := range []int{2000, 4000, 8000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			var metadata strings.Builder

			metadata.WriteString(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"`)

			for i := range n {
				fmt.Fprintf(&metadata, ` a%d=""`, i)
			}

			metadata.WriteString(">" + strings.Repeat(`<RoleDescriptor xsi:type="b:T"/>`, n) + "</EntityDescriptor>")

			for b.Loop() {
				if err := xml.Unmarshal([]byte(metadata.String()), &EntityDescriptor{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
