// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/xml"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestSignatureVerifierContent(t *testing.T) {
	change := func(attribute, value string) func(*etree.Element) *etree.Element {
		return func(el *etree.Element) *etree.Element {
			changed := el.Copy()
			changed.CreateAttr(attribute, value)

			return changed
		}
	}

	testCases := []struct {
		name        string
		have        func(*etree.Element) *etree.Element
		expected    string
		expectedErr string
	}{
		{name: "TheElement", have: func(el *etree.Element) *etree.Element { return el }, expected: "https://other.example.com/slo"},
		{name: "WhatIsCovered", have: change("Destination", "covered"), expected: "covered"},
		{name: "Nothing", have: func(*etree.Element) *etree.Element { return nil }, expectedErr: "returned no element"},
		{name: "AnotherID", have: change("ID", "id-other"), expectedErr: "another ID"},
		{name: "AnotherNamespace", have: change("xmlns:samlp", "urn:other"), expectedErr: "another element"},
		{name: "AChild", have: func(el *etree.Element) *etree.Element { return el.SelectElement("Status") }, expectedErr: "another element: Status"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, body := signedLogoutResponseForOtherDestination(t)
			spConfig(&test.SP).SignatureVerifier = returningVerifier(tc.have)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(body))

			verified, err := test.SP.verifySignature(t.Context(), doc.Root())
			if tc.expectedErr != "" {
				require.ErrorIs(t, err, saml.ErrInvalidSignature)
				assert.ErrorContains(t, err, tc.expectedErr)
				assert.Nil(t, verified)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, verified.SelectAttrValue("Destination", ""))
		})
	}
}

func TestSignatureVerifierConditionType(t *testing.T) {
	testCases := []struct {
		name     string
		have     SignatureVerifier
		expected xml.Name
	}{
		{name: "SignedContent", have: recordingVerifier{}},
		{name: "ReceivedElement", have: returningVerifier(func(el *etree.Element) *etree.Element { return el }), expected: delegationType},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)
			spConfig(test.sp).SignatureVerifier = tc.have

			var types []xml.Name

			spConfig(test.sp).ValidateCondition = func(_ context.Context, condition ExtensionCondition) error {
				types = append(types, condition.Type)

				return nil
			}

			response := test.response(t, loginRequestID, test.assertionWithConditions(t, delegationCondition))
			declareDelegation(t, response)

			_, err := test.parse(t, response, loginRequestID)
			require.NoError(t, err)
			assert.Equal(t, []xml.Name{tc.expected}, types)
		})
	}
}

type returningVerifier func(*etree.Element) *etree.Element

func (v returningVerifier) VerifySignature(_ *ValidationContext, el *etree.Element) (*etree.Element, error) {
	return v(el), nil
}

var (
	_ SignatureVerifier = returningVerifier(nil)
)
