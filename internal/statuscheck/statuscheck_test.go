// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package statuscheck

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDetailChild(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "ShouldAcceptPrefixDeclaredOnChild", have: `<a:Detail xmlns:a="urn:a" a:kind="x"/>`},
		{name: "ShouldAcceptPrefixDeclaredOnDescendant", have: `<a:Detail xmlns:a="urn:a"><b:Item xmlns:b="urn:b" b:kind="x"/></a:Detail>`},
		{name: "ShouldAcceptXMLPrefix", have: `<a:Detail xmlns:a="urn:a" xml:lang="en"/>`},
		{name: "ShouldRefusePrefixNotDeclaredOnChild", have: `<a:Detail xmlns:a="urn:a" c:kind="x"/>`, expected: "the attribute c:kind in the StatusDetail child a:Detail has a prefix that is not declared within it"},
		{name: "ShouldRefusePrefixNotDeclaredOnDescendant", have: `<a:Detail xmlns:a="urn:a"><a:Item c:kind="x"/></a:Detail>`, expected: "the attribute c:kind in the StatusDetail child a:Detail has a prefix that is not declared within it"},
		{name: "ShouldRefuseChildWithoutNamespace", have: `<Detail/>`, expected: "the StatusDetail child Detail is not in a namespace that it declares"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := DetailChild(parse(t, tc.have))

			if tc.expected == "" {
				assert.NoError(t, err)

				return
			}

			assert.EqualError(t, err, tc.expected)
		})
	}

	parent := parse(t, `<p:Parent xmlns:p="urn:p" xmlns:c="urn:c"><a:Detail xmlns:a="urn:a" c:kind="x"/></p:Parent>`)
	assert.Error(t, DetailChild(parent.ChildElements()[0]))
	assert.EqualError(t, DetailChild(nil), "the StatusDetail has a nil child")
}

func TestIsCodeURI(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected bool
	}{
		{name: "ShouldAcceptURN", have: "urn:oasis:names:tc:SAML:2.0:status:NoPassive", expected: true},
		{name: "ShouldAcceptURL", have: "https://example.com/status/custom", expected: true},
		{name: "ShouldRefuseRelative", have: "custom"},
		{name: "ShouldRefuseEmpty"},
		{name: "ShouldRefuseWhiteSpace", have: "urn:a b"},
		{name: "ShouldRefuseNewLine", have: "urn:a\n"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, IsCodeURI(tc.have))
		})
	}
}

func parse(t *testing.T, xml string) *etree.Element {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(xml))

	return doc.Root()
}
