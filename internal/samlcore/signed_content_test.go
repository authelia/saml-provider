// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestRemoveUnusedNamespaceDeclarations(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a" xmlns:b="urn:b" xmlns:c="urn:c" xmlns:d="urn:d" xmlns:e="urn:e" c:attr="1">`+
		`<b:child xmlns:unused="urn:u"/><x xmlns:e="urn:e"><e:y/></x></a:root>`))
	original, err := doc.WriteToString()
	require.NoError(t, err)

	stripped := removeUnusedNamespaceDeclarations(doc.Root())

	result := etree.NewDocument()
	result.SetRoot(stripped)
	got, err := result.WriteToString()
	require.NoError(t, err)
	assert.Equal(t, got, `<a:root xmlns:a="urn:a" xmlns:b="urn:b" xmlns:c="urn:c" c:attr="1">`+
		`<b:child/><x xmlns:e="urn:e"><e:y/></x></a:root>`)

	after, err := doc.WriteToString()
	require.NoError(t, err)
	assert.Equal(t, after, original, "the signed document must not change")
}

func TestUnmarshalElementIgnoresDeclarationsFromOutsideTheSubtree(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a">`+
		`<Value:outside xmlns:Value="forged"/><a:signed Value="original"/></a:root>`))

	var signed struct {
		Value string `xml:",attr"`
	}
	require.NoError(t, UnmarshalElement(doc.Root().ChildElements()[1], &signed))
	assert.Equal(t, signed.Value, "original")
}

func TestParseResponseKeepsAttributeValueTypes(t *testing.T) {
	var value struct {
		Value saml.AttributeValue
	}

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<root xmlns:xs="http://www.w3.org/2001/XMLSchema"><Value xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">alice</Value></root>`))
	require.NoError(t, UnmarshalElement(doc.Root(), &value))
	assert.Equal(t, value.Value.Type, "xs:string")
	assert.Equal(t, value.Value.Value, "alice")
}

func TestRemoveUnusedNamespaceDeclarationsIgnoresSignatureContent(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a" xmlns:signed="urn:s" xmlns:onlysig="urn:o" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`+
		`<ds:Signature><onlysig:x/><signed:x/></ds:Signature><signed:y/></a:root>`))

	result := etree.NewDocument()
	result.SetRoot(removeUnusedNamespaceDeclarations(doc.Root()))
	got, err := result.WriteToString()
	require.NoError(t, err)
	assert.Equal(t, got, `<a:root xmlns:a="urn:a" xmlns:signed="urn:s">`+
		`<ds:Signature><onlysig:x/><signed:x/></ds:Signature><signed:y/></a:root>`)
}
