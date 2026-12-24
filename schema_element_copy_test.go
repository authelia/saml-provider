package saml

import (
	"sync"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An element that the application supplied is written as often as Element is called, stays where the application has
// it, and is not changed. The race detector reports a call that changes it.
func TestElementCopiesSuppliedElements(t *testing.T) {
	const raw = `<a:owner xmlns:a="urn:a"><b:supplied xmlns:b="urn:b" xmlns:unused="urn:unused" z="1" a="2"><b:child>text</b:child></b:supplied></a:owner>`

	for name, build := range map[string]func(el *etree.Element) func() (*etree.Element, error){
		"StatusDetail": func(el *etree.Element) func() (*etree.Element, error) {
			detail := StatusDetail{Children: []*etree.Element{el}}

			return func() (*etree.Element, error) { return detail.Element(), nil }
		},
		"EncryptedAssertion": func(el *etree.Element) func() (*etree.Element, error) {
			return (&Response{EncryptedAssertion: el}).Element
		},
		"signature of an assertion": func(el *etree.Element) func() (*etree.Element, error) {
			return (&Assertion{Signature: el}).Element
		},
		"signature of a response": func(el *etree.Element) func() (*etree.Element, error) {
			response := &Response{}
			response.Signature = el

			return response.Element
		},
		"signature of a request": func(el *etree.Element) func() (*etree.Element, error) {
			request := &AuthnRequest{}
			request.Signature = el

			return func() (*etree.Element, error) { return request.Element(), nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			owner := etree.NewDocument()
			require.NoError(t, owner.ReadFromString(raw))

			supplied := owner.Root().ChildElements()[0]
			element := build(supplied)

			written := make([]string, 4)

			var wg sync.WaitGroup

			for i := range written {
				wg.Go(func() {
					el, err := element()
					if !assert.NoError(t, err) {
						return
					}

					doc := etree.NewDocument()
					doc.SetRoot(el)

					written[i], err = doc.WriteToString()
					assert.NoError(t, err)
				})
			}

			wg.Wait()

			for _, w := range written {
				assert.Contains(t, w, "<b:child>text</b:child>")
				assert.Equal(t, written[0], w)
			}

			after, err := owner.WriteToString()
			require.NoError(t, err)
			assert.Equal(t, raw, after)
			assert.Same(t, owner.Root(), supplied.Parent())
		})
	}
}
