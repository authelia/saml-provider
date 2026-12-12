package xmlrv

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nest returns depth elements, each in the one before.
func nest(depth int) []byte {
	return []byte(strings.Repeat("<a>", depth) + strings.Repeat("</a>", depth))
}

func TestValidateDepthLimit(t *testing.T) {
	assert.NoError(t, Validate(nest(MaxDepth)))

	err := Validate(nest(MaxDepth + 1))
	require.ErrorIs(t, err, ErrTooDeep)

	// The error is where the element that is one too deep starts.
	var verr ValidationError

	require.True(t, errors.As(err, &verr))
	assert.Equal(t, int64(MaxDepth*len("<a>")), verr.Start)
	assert.Equal(t, int64(1), verr.Line)
	assert.Equal(t, int64(MaxDepth*len("<a>")+1), verr.Column)
}

// The depth is that of the elements open at once, not the number of elements.
func TestValidateDepthCountsOpenElements(t *testing.T) {
	assert.NoError(t, Validate([]byte("<r>"+strings.Repeat("<a><b/></a>", 10*MaxDepth)+"</r>")))
	assert.NoError(t, Validate([]byte(strings.Repeat(string(nest(MaxDepth)), 10))))
}

// The decoder isn't strict, so an end tag may close nothing. It must not let more elements be opened.
func TestValidateDepthUnmatchedEndTags(t *testing.T) {
	data := strings.Repeat("</a>", 10*MaxDepth) + string(nest(MaxDepth+1))
	assert.ErrorIs(t, Validate([]byte(data)), ErrTooDeep)
}

// declaring returns n elements, each in the one before, that each declare perElement namespaces.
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

func TestValidateNamespacesInScopeLimit(t *testing.T) {
	assert.NoError(t, Validate(declaring(MaxNamespacesInScope/4, 4)))
	assert.NoError(t, Validate(declaring(1, MaxNamespacesInScope)))

	assert.ErrorIs(t, Validate(declaring(MaxNamespacesInScope/4+1, 4)), ErrTooManyNamespaces)
	assert.ErrorIs(t, Validate(declaring(1, MaxNamespacesInScope+1)), ErrTooManyNamespaces)
}

// A default namespace declaration is in scope as a prefixed one is, and a prefix declared again on an element
// within counts again, as each declaration is one more that a namespace context holds and copies.
func TestValidateNamespacesInScopeCountsDefaultAndRedeclared(t *testing.T) {
	inner := strings.Repeat(`<a xmlns="urn:a" xmlns:p="urn:p">`, MaxNamespacesInScope/2)
	closing := strings.Repeat("</a>", MaxNamespacesInScope/2)

	assert.NoError(t, Validate([]byte(inner+closing)))
	assert.ErrorIs(t, Validate([]byte(`<r xmlns="urn:r">`+inner+closing+"</r>")), ErrTooManyNamespaces)
}

// Declarations repeated on sibling elements, as some identity providers write xmlns:xs and xmlns:xsi on every
// AttributeValue, are never in scope together.
func TestValidateNamespacesOnSiblingsDoNotAddUp(t *testing.T) {
	sibling := `<v xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">x</v>`

	assert.NoError(t, Validate([]byte("<r>"+strings.Repeat(sibling, 10*MaxNamespacesInScope)+"</r>")))
}

// An attribute that only looks like a declaration isn't one.
func TestValidateNamespacesInScopeIgnoresOtherAttributes(t *testing.T) {
	var b strings.Builder

	b.WriteString("<r")

	for i := range 10 * MaxNamespacesInScope {
		fmt.Fprintf(&b, ` xmlnsa%d="" a:xmlns%d=""`, i, i)
	}

	b.WriteString(` xmlns:a="urn:a"/>`)

	assert.NoError(t, Validate([]byte(b.String())))
}

// A document over a limit is refused before the rest of it is read, so what that costs doesn't depend on what
// follows.
func TestValidateLimitsRefuseEarly(t *testing.T) {
	tail := strings.Repeat(`<a b:c=""/>`, 100000)

	for name, data := range map[string]string{
		"too deep":            string(nest(MaxDepth+1)) + tail,
		"too many namespaces": string(declaring(1, MaxNamespacesInScope+1)) + tail,
	} {
		t.Run(name, func(t *testing.T) {
			err := Validate([]byte(data))
			require.Error(t, err)

			var verr ValidationError

			require.True(t, errors.As(err, &verr))
			assert.Less(t, verr.End, int64(len(data)-len(tail)+1))
		})
	}
}
