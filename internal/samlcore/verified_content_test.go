// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestElementToBytesDoesNotRebindDeclarationOnSubtree(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a"><b:signed xmlns:b="urn:b"><c:x xmlns:c="urn:c"/></b:signed><b:out xmlns:b="urn:other"/></a:root>`))

	buf, err := ElementToBytes(doc.Root().ChildElements()[0])
	require.NoError(t, err)
	assert.Contains(t, string(buf), `xmlns:b="urn:b"`)
	assert.False(t, strings.Contains(string(buf), "urn:other"))
}

func TestElementToBytesUsesBindingsInScopeAtTheElement(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a" xmlns:b="urn:outer">`+
		`<a:el><a:inner xmlns:b="urn:inner"><b:x/></a:inner><a:n><a:m><b:y/></a:m></a:n></a:el></a:root>`))

	buf, err := ElementToBytes(doc.Root().ChildElements()[0])
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(buf))
	assert.Equal(t, parsed.Root().SelectAttrValue("xmlns:b", ""), "urn:outer")
	assert.Equal(t, parsed.Root().FindElement(".//y").NamespaceURI(), "urn:outer")
	assert.Equal(t, parsed.Root().FindElement(".//x").NamespaceURI(), "urn:inner")
}

func TestElementToBytesLeavesInnerDeclarationsWithDescendants(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a"><a:el><c:x xmlns:c="urn:c"/></a:el></a:root>`))

	buf, err := ElementToBytes(doc.Root().ChildElements()[0])
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(buf))
	assert.Nil(t, parsed.Root().SelectAttr("xmlns:c"))
	assert.Equal(t, parsed.Root().FindElement(".//x").NamespaceURI(), "urn:c")
}

func TestElementToBytesCopiesDefaultNamespaceInScope(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a" xmlns="urn:default"><el/></a:root>`))

	buf, err := ElementToBytes(doc.Root().ChildElements()[0])
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromBytes(buf))
	assert.Equal(t, parsed.Root().NamespaceURI(), "urn:default")
}

func TestElementToBytesReturnsErrorForInvalidNamespaceContext(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a:root xmlns:a="urn:a" xmlns:xmlns="urn:reserved"><a:el/></a:root>`))

	_, err := ElementToBytes(doc.Root().ChildElements()[0])
	assert.NotNil(t, err)
}
