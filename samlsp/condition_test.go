// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/xml"
	"errors"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestSPRefusesUnknownConditions(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{name: "OneTimeUse", have: `<saml:OneTimeUse xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`},
		{name: "ProxyRestriction", have: `<ProxyRestriction xmlns="urn:oasis:names:tc:SAML:2.0:assertion" Count="1"/>`},
		{name: "DelegationRestriction", have: delegationCondition, expected: `type "DelegationRestrictionType" in namespace "urn:oasis:names:tc:SAML:2.0:conditions:delegation"`},
		{name: "WithoutType", have: `<saml:Condition xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`, expected: `element "Condition" in namespace "urn:oasis:names:tc:SAML:2.0:assertion", type ""`},
		{name: "OfAnotherNamespace", have: `<x:Restriction xmlns:x="urn:x"/>`, expected: `element "Restriction" in namespace "urn:x"`},
		{name: "NameOfAKnownOneInAnotherNamespace", have: `<x:OneTimeUse xmlns:x="urn:x"/>`, expected: `element "OneTimeUse" in namespace "urn:x"`},
		{name: "InNoNamespace", have: `<OneTimeUse/>`, expected: `element "OneTimeUse" in namespace ""`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)
			test.signature.Canonicalizer = dsig.MakeC14N10RecCanonicalizer()

			assertion, err := test.parse(t, test.response(t, loginRequestID, test.assertionWithConditions(t, tc.have)), loginRequestID)
			if tc.expected != "" {
				require.ErrorIs(t, err, saml.ErrInvalidResponse)
				assert.Nil(t, assertion)
				assert.ErrorContains(t, privateError(err), "a condition that is not understood")
				assert.ErrorContains(t, privateError(err), tc.expected)

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, assertion)
		})
	}
}

func TestSPValidateCondition(t *testing.T) {
	refused := errors.New("the delegate is not trusted")

	testCases := []struct {
		name     string
		have     []string
		declare  map[string]string
		unsigned bool
		result   error
		expected []xml.Name
	}{
		{name: "Accepted", have: []string{delegationCondition}, expected: []xml.Name{delegationType}},
		{name: "Refused", have: []string{delegationCondition}, result: refused, expected: []xml.Name{delegationType}},
		{name: "RefusedBeforeTheNext", have: []string{delegationCondition, delegationCondition}, result: refused, expected: []xml.Name{delegationType}},
		{name: "EachIsValidated", have: []string{delegationCondition, `<x:Restriction xmlns:x="urn:x"/>`}, expected: []xml.Name{delegationType, {}}},
		{
			name:     "NamespacesDeclaredAround",
			have:     []string{`<saml:Condition s:type="d:DelegationRestrictionType"/>`},
			declare:  map[string]string{"xmlns:s": "http://www.w3.org/2001/XMLSchema-instance", "xmlns:d": delegationType.Space},
			expected: []xml.Name{delegationType},
		},
		{
			name:     "TypeInTheDefaultNamespace",
			have:     []string{`<saml:Condition xmlns="urn:x" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type=" T "/>`},
			expected: []xml.Name{{Space: "urn:x", Local: "T"}},
		},
		{
			name:     "TypeInNoNamespace",
			have:     []string{`<saml:Condition xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="T"/>`},
			expected: []xml.Name{{Local: "T"}},
		},
		{
			name:     "TypeWithAPrefixThatIsNotDeclared",
			have:     []string{`<saml:Condition xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="d:DelegationRestrictionType"/>`},
			expected: []xml.Name{{}},
		},
		{
			name:     "TypeOfAnotherNamespace",
			have:     []string{`<saml:Condition xmlns:x="urn:x" xmlns:d="urn:oasis:names:tc:SAML:2.0:conditions:delegation" x:type="d:DelegationRestrictionType"/>`},
			expected: []xml.Name{{}},
		},
		{name: "TypeWithAPrefixThatIsNotSigned", have: []string{delegationCondition}, unsigned: true, expected: []xml.Name{{}}},
		{name: "NotCalledForConditionsOfSAML", have: []string{`<saml:OneTimeUse/>`}, result: refused},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)

			if !tc.unsigned {
				test.signature.Canonicalizer = dsig.MakeC14N10RecCanonicalizer()
			}

			var conditions []ExtensionCondition

			spConfig(test.sp).ValidateCondition = func(_ context.Context, condition ExtensionCondition) error {
				conditions = append(conditions, condition)

				return tc.result
			}

			el := test.assertionWithConditions(t, tc.have...)
			for name, namespace := range tc.declare {
				el.CreateAttr(name, namespace)
			}

			response := test.response(t, loginRequestID, el)
			if tc.unsigned {
				declareDelegation(t, response)
			}

			assertion, err := test.parse(t, response, loginRequestID)

			types := make([]xml.Name, 0, len(conditions))

			for _, condition := range conditions {
				types = append(types, condition.Type)

				assert.Equal(t, "id-assertion", condition.Assertion.ID)
				assert.Nil(t, condition.Element.Parent())
			}

			assert.Equal(t, append([]xml.Name{}, tc.expected...), types)

			if tc.result != nil && len(tc.expected) != 0 {
				require.ErrorIs(t, err, saml.ErrInvalidResponse)
				require.ErrorIs(t, privateError(err), refused)
				assert.Nil(t, assertion)

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, assertion)
		})
	}

	t.Run("Element", func(t *testing.T) {
		test := newLoginResponseTest(t)

		spConfig(test.sp).ValidateCondition = func(_ context.Context, condition ExtensionCondition) error {
			delegate := condition.Element.FindElement("./Delegate")
			require.NotNil(t, delegate)
			assert.Equal(t, delegationType.Space, delegate.NamespaceURI())
			assert.Equal(t, "https://portal.example.com", delegate.FindElement("./NameID").Text())

			return nil
		}

		_, err := test.parse(t, test.response(t, loginRequestID, test.assertionWithConditions(t, delegationCondition)), loginRequestID)
		require.NoError(t, err)
	})

	t.Run("NotCalledWithoutAValidSignature", func(t *testing.T) {
		test := newLoginResponseTest(t)

		spConfig(test.sp).ValidateCondition = func(context.Context, ExtensionCondition) error {
			t.Error("the condition of an assertion that nothing signed was validated")

			return nil
		}

		_, err := test.parse(t, test.unsignedResponse(t, loginRequestID, test.assertionWithConditions(t, delegationCondition)), loginRequestID)
		require.ErrorIs(t, err, saml.ErrSignatureRequired)
	})
}

func TestSPRefusesUnknownConditionsOfAnAnswer(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(ctx context.Context, condition ExtensionCondition) error
		expected string
	}{
		{name: "Default", expected: "a condition that is not understood"},
		{name: "Accepted", have: func(context.Context, ExtensionCondition) error { return nil }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)
			spConfig(test.sp).ValidateCondition = tc.have

			metadata := spStore(test.sp).IDPMetadata
			metadata.AttributeAuthorityDescriptors = []saml.AttributeAuthorityDescriptor{{
				RoleDescriptor:    metadata.IDPSSODescriptors[0].RoleDescriptor,
				AttributeServices: []saml.Endpoint{{Binding: saml.SOAPBinding, Location: "https://idp.example.com/attributes"}},
			}}

			test.template.Version = "2.0"

			response := test.unsignedResponse(t, "id-query", test.assertionWithConditions(t, delegationCondition))
			response.RemoveAttr("Destination")

			envelope := etree.NewElement("soap:Envelope")
			envelope.CreateAttr("xmlns:soap", "http://schemas.xmlsoap.org/soap/envelope/")
			envelope.CreateElement("soap:Body").AddChild(test.sign(t, response))

			query := &saml.AttributeQuery{ID: "id-query", Destination: "https://idp.example.com/attributes"}

			result, err := test.sp.ParseXMLAttributeQueryResponse(context.Background(), elementDocument(t, envelope), query, *test.template.Subject.NameID)
			if tc.expected != "" {
				require.Error(t, err)
				assert.ErrorContains(t, privateError(err), tc.expected)

				return
			}

			require.NoError(t, privateError(err))
			assert.NotNil(t, result)
		})
	}
}

func (r *loginResponseTest) assertionWithConditions(t *testing.T, conditions ...string) *etree.Element {
	t.Helper()

	el := r.assertion(t, "id-assertion", loginRequestID)

	for _, condition := range conditions {
		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromString(condition))
		el.FindElement("./Conditions").AddChild(doc.Root())
	}

	return el
}

// declareDelegation declares the prefix of the type of delegationCondition in response, which signing it exclusively
// removes as nothing but the value of an attribute uses it. The signature doesn't cover it.
func declareDelegation(t *testing.T, response *etree.Element) {
	t.Helper()

	condition := response.FindElement("./Assertion/Conditions/Condition")
	require.NotNil(t, condition)
	require.Nil(t, condition.SelectAttr("xmlns:del"))
	condition.CreateAttr("xmlns:del", delegationType.Space)
}
