// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

// Namespaces in XML §6.2.
func TestUnmarshalMessageForeignAttributes(t *testing.T) {
	const have = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
		xmlns:x="urn:x" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="id-1" x:ID="id-2" x:InResponseTo="id-3">
		<samlp:Status><samlp:StatusCode Value="a" x:Value="b"/><samlp:StatusDetail><saml:NameID x:Format="kept">d</saml:NameID></samlp:StatusDetail></samlp:Status>
		<saml:Assertion ID="id-4" x:ID="id-5">
			<saml:Subject><saml:NameID x:Format="b" Format="a">alice</saml:NameID></saml:Subject>
			<saml:Conditions NotOnOrAfter="2026-01-01T00:00:00Z" x:NotOnOrAfter="2099-01-01T00:00:00Z" xmlns:NotBefore="2000-01-01T00:00:00Z"/>
			<saml:AttributeStatement>
				<saml:Attribute Name="a" x:Name="b">
					<saml:AttributeValue xsi:type="xs:string" x:type="b" x:nil="true">v</saml:AttributeValue>
				</saml:Attribute>
			</saml:AttributeStatement>
		</saml:Assertion>
	</samlp:Response>`

	var response saml.Response

	require.NoError(t, UnmarshalMessage([]byte(have), &response))
	assert.Equal(t, "id-1", response.ID)
	assert.Empty(t, response.InResponseTo)
	assert.Equal(t, "a", response.Status.StatusCode.Value)
	require.Len(t, response.Status.StatusDetail.Children, 1)
	assert.Contains(t, ElementToString(response.Status.StatusDetail.Children[0]), `Format="kept"`)

	assertion := response.Assertion
	require.NotNil(t, assertion)
	assert.Equal(t, "id-4", assertion.ID)
	assert.Equal(t, "a", assertion.Subject.NameID.Format)
	assert.Equal(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), assertion.Conditions.NotOnOrAfter.UTC())
	assert.True(t, assertion.Conditions.NotBefore.IsZero())

	attribute := assertion.AttributeStatements[0].Attributes[0]
	assert.Equal(t, "a", attribute.Name)
	require.Len(t, attribute.Attrs, 1)
	assert.Equal(t, "urn:x", attribute.Attrs[0].Name.Space)
	assert.Equal(t, []saml.AttributeValue{{Type: "xs:string", Value: "v"}}, attribute.Values)
}

func TestUnmarshalMessageWithoutRoot(t *testing.T) {
	assert.ErrorContains(t, UnmarshalMessage([]byte("<!-- -->"), &saml.LogoutRequest{}), "no root")
}
