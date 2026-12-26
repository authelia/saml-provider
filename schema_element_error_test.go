// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/golden"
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

func TestIDPMakeAssertionElReturnsCanonicalizationError(t *testing.T) {
	for name, sign := range map[string]ResponseSigning{"assertion signed": SignAssertion, "response signed": SignResponse} {
		t.Run(name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().IssuancePolicy = issuancePolicyFunc(func(_ IssuanceRequest) (Issuance, error) {
				return Issuance{Sign: sign, AssertionEncryption: NoAssertionEncryption}, nil
			})

			req := IdpAuthnRequest{
				Now:           testNow(),
				IDP:           &test.IDP,
				RequestBuffer: golden.Get(t, "TestIDPMakeResponse_request_buffer"),
				HTTPRequest:   httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", nil),
			}
			require.NoError(t, req.Validate())
			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &Session{ID: "f00df00df00d", NameID: "alice"}))

			req.Assertion.Subject.EncryptedID = etree.NewElement("x:EncryptedID")

			require.NotPanics(t, func() {
				assert.ErrorContains(t, req.MakeResponse(), "undeclared namespace prefix")
			})
			assert.Nil(t, req.assertionEl)
			assert.Nil(t, req.responseEl)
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
