// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/golden"
)

func TestIDPMakeAssertionElReturnsCanonicalizationError(t *testing.T) {
	testCases := []struct {
		name string
		have saml.ResponseSigning
	}{{name: "AssertionSigned", have: saml.SignAssertion}, {name: "ResponseSigned", have: saml.SignResponse}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := NewIdentityProviderTest(t, applyKey)
			test.Config().IssuancePolicy = issuancePolicyFunc(func(_ IssuanceRequest) (Issuance, error) {
				return Issuance{Sign: tc.have, AssertionEncryption: saml.NoAssertionEncryption}, nil
			})

			req := AuthnRequest{
				Now:           testNow(),
				IDP:           &test.IDP,
				RequestBuffer: golden.Get(t, "idp/make_response_request.xml"),
				HTTPRequest:   httptest.NewRequest(http.MethodPost, "https://idp.example.com/saml/sso", nil),
			}
			require.NoError(t, req.Validate())
			require.NoError(t, DefaultAssertionMaker{}.MakeAssertion(context.Background(), &req, &saml.Session{ID: "f00df00df00d", NameID: "alice"}))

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
