// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssertionElementReturnsCanonicalizationError(t *testing.T) {
	testCases := map[string]func() (*etree.Element, error){
		"Assertion": undeclaredPrefixAssertion().Element,
		"Response":  (&Response{ID: "id-2", Version: "2.0", Assertion: undeclaredPrefixAssertion()}).Element,
		"ArtifactResponse": (&ArtifactResponse{
			ID: "id-3", Version: "2.0",
			Response: &Response{ID: "id-2", Version: "2.0", Assertion: undeclaredPrefixAssertion()},
		}).Element,
	}

	for name, element := range testCases {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				el, err := element()
				assert.ErrorContains(t, err, "undeclared namespace prefix")
				assert.Nil(t, el)
			})
		})
	}
}

func mustElement(el *etree.Element, err error) *etree.Element {
	if err != nil {
		panic(err)
	}

	return el
}

func undeclaredPrefixAssertion() *Assertion {
	return &Assertion{
		ID:      "id-1",
		Issuer:  Issuer{Value: "https://idp.example.com/saml/metadata"},
		Subject: &Subject{EncryptedID: etree.NewElement("x:EncryptedID")},
	}
}
