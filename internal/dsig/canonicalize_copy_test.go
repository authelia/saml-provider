// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInclusiveCanonicalizationLeavesTheInputUnchanged(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<a xmlns="urn:a" xmlns:p="urn:p" z="1" p:y="2"><!-- c --><b xmlns="urn:a" xmlns:p="urn:p"><c p:x="3" a="4">text</c></b></a>`))

	before, err := doc.WriteToString()
	require.NoError(t, err)

	for _, c := range []Canonicalizer{MakeC14N11Canonicalizer(), MakeC14N10RecCanonicalizer()} {
		_, err = c.Canonicalize(doc.Root())
		require.NoError(t, err)
	}

	after, err := doc.WriteToString()
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

func TestInclusiveCanonicalizationCopiesTheTreeOnce(t *testing.T) {
	shallow, deep := nestedElements(t, 200), nestedElements(t, 400)
	c := MakeC14N11Canonicalizer()

	allocs := func(el *etree.Element) float64 {
		return testing.AllocsPerRun(5, func() {
			_, err := c.Canonicalize(el)
			require.NoError(t, err)
		})
	}

	assert.Less(t, allocs(deep), 3*allocs(shallow))
}

func nestedElements(t *testing.T, depth int) *etree.Element {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(strings.Repeat(`<e a="1">`, depth)+strings.Repeat(`</e>`, depth)))

	return doc.Root()
}
