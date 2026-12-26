// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlrv

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateDepthLimit(t *testing.T) {
	assert.NoError(t, Validate(nest(MaxDepth)))

	err := Validate(nest(MaxDepth + 1))
	require.ErrorIs(t, err, ErrTooDeep)

	verr, ok := errors.AsType[ValidationError](err)

	require.True(t, ok)
	assert.Equal(t, int64(MaxDepth*len("<a>")), verr.Start)
	assert.Equal(t, int64(1), verr.Line)
	assert.Equal(t, int64(MaxDepth*len("<a>")+1), verr.Column)
}

func TestValidateDepthCountsOpenElements(t *testing.T) {
	assert.NoError(t, Validate([]byte("<r>"+strings.Repeat("<a><b/></a>", 10*MaxDepth)+"</r>")))
	assert.NoError(t, Validate([]byte("<r>"+strings.Repeat(string(nest(MaxDepth-1)), 10)+"</r>")))
}

func TestValidateDepthUnmatchedEndTags(t *testing.T) {
	data := strings.Repeat("</a>", 10*MaxDepth) + string(nest(MaxDepth+1))
	assert.ErrorIs(t, Validate([]byte(data)), ErrTooDeep)
}

func TestValidateNamespacesInScopeLimit(t *testing.T) {
	assert.NoError(t, Validate(declaring(MaxNamespacesInScope/4, 4)))
	assert.NoError(t, Validate(declaring(1, MaxNamespacesInScope)))

	assert.ErrorIs(t, Validate(declaring(MaxNamespacesInScope/4+1, 4)), ErrTooManyNamespaces)
	assert.ErrorIs(t, Validate(declaring(1, MaxNamespacesInScope+1)), ErrTooManyNamespaces)
}

func TestValidateNamespacesInScopeCountsDefaultAndRedeclared(t *testing.T) {
	inner := strings.Repeat(`<a xmlns="urn:a" xmlns:p="urn:p">`, MaxNamespacesInScope/2)
	closing := strings.Repeat("</a>", MaxNamespacesInScope/2)

	assert.NoError(t, Validate([]byte(inner+closing)))
	assert.ErrorIs(t, Validate([]byte(`<r xmlns="urn:r">`+inner+closing+"</r>")), ErrTooManyNamespaces)
}

func TestValidateNamespacesOnSiblingsDoNotAddUp(t *testing.T) {
	sibling := `<v xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">x</v>`

	assert.NoError(t, Validate([]byte("<r>"+strings.Repeat(sibling, 10*MaxNamespacesInScope)+"</r>")))
}

func TestValidateNamespacesInScopeIgnoresOtherAttributes(t *testing.T) {
	var b strings.Builder

	b.WriteString("<r")

	for i := range 10 * MaxNamespacesInScope {
		fmt.Fprintf(&b, ` xmlnsa%d="" a:xmlns%d=""`, i, i)
	}

	b.WriteString(` xmlns:a="urn:a"/>`)

	assert.NoError(t, Validate([]byte(b.String())))
}

func TestValidateLimitsRefuseEarly(t *testing.T) {
	tail := strings.Repeat(`<a b:c=""/>`, 100000)

	testCases := []struct {
		name string
		have string
	}{
		{name: "TooDeep", have: string(nest(MaxDepth+1)) + tail},
		{name: "TooManyNamespaces", have: string(declaring(1, MaxNamespacesInScope+1)) + tail},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate([]byte(tc.have))
			require.Error(t, err)

			verr, ok := errors.AsType[ValidationError](err)

			require.True(t, ok)
			assert.Less(t, verr.End, int64(len(tc.have)-len(tail)+1))
		})
	}
}

func nest(depth int) []byte {
	return []byte(strings.Repeat("<a>", depth) + strings.Repeat("</a>", depth))
}

func declaring(n, perElement int) []byte {
	var b strings.Builder

	for i := range n {
		fmt.Fprintf(&b, "<e%d", i)

		for j := range perElement {
			fmt.Fprintf(&b, ` xmlns:p%d_%d="urn:p"`, i, j)
		}

		b.WriteString(">")
	}

	for i := n - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "</e%d>", i)
	}

	return []byte(b.String())
}
