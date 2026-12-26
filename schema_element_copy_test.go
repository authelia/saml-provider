package saml

import (
	"sync"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestElementCopiesSuppliedElements(t *testing.T) {
	const raw = `<a:owner xmlns:a="urn:a"><b:supplied xmlns:b="urn:b" xmlns:unused="urn:unused" z="1" a="2"><b:child>text</b:child></b:supplied></a:owner>`

	testCases := []struct {
		name string
		have func(el *etree.Element) func() (*etree.Element, error)
	}{
		{name: "StatusDetail", have: func(el *etree.Element) func() (*etree.Element, error) {
			detail := StatusDetail{Children: []*etree.Element{el}}

			return func() (*etree.Element, error) { return detail.Element(), nil }
		}},
		{name: "EncryptedAssertion", have: func(el *etree.Element) func() (*etree.Element, error) {
			return (&Response{EncryptedAssertion: el}).Element
		}},
		{name: "SignatureOfAnAssertion", have: func(el *etree.Element) func() (*etree.Element, error) {
			return (&Assertion{Signature: el}).Element
		}},
		{name: "SignatureOfAResponse", have: func(el *etree.Element) func() (*etree.Element, error) {
			response := &Response{}
			response.Signature = el

			return response.Element
		}},
		{name: "SignatureOfARequest", have: func(el *etree.Element) func() (*etree.Element, error) {
			request := &AuthnRequest{}
			request.Signature = el

			return func() (*etree.Element, error) { return request.Element(), nil }
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			owner := etree.NewDocument()
			require.NoError(t, owner.ReadFromString(raw))

			supplied := owner.Root().ChildElements()[0]
			element := tc.have(supplied)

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
