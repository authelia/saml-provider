// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/xmlutil"
)

func TestIssuanceOneTimeUse(t *testing.T) {
	for _, include := range []bool{false, true} {
		t.Run(map[bool]string{false: "Omitted", true: "Included"}[include], func(t *testing.T) {
			test := issuanceTestIDP(t)
			issuanceFor(test, ServiceProviderIssuance{IncludeOneTimeUse: include})

			responseEl, responseXML, id := issuanceSSO(t, test)

			_, signature, _ := issuanceSignatures(t, &test.SP, responseEl)
			require.True(t, signature != nil, "the assertion is not signed")

			conditions := signature.Parent().SelectElement("Conditions")
			require.True(t, conditions != nil, "the assertion has no Conditions")

			var found []*etree.Element

			for _, child := range conditions.ChildElements() {
				if child.Tag == "OneTimeUse" {
					found = append(found, child)
				}
			}

			assertion := issuanceAccept(t, &test.SP, responseXML, []string{id})

			if !include {
				assert.Empty(t, found)
				assert.Nil(t, assertion.Conditions.OneTimeUse)

				return
			}

			require.Len(t, found, 1)
			assert.Equal(t, found[0].NamespaceURI(), samlAssertionNS)
			assert.Empty(t, found[0].ChildElements())
			assert.Empty(t, found[0].Attr)
			assert.NotNil(t, assertion.Conditions.OneTimeUse)
		})
	}
}

func TestIssuanceSignatureKeyName(t *testing.T) {
	testCases := []struct {
		name     string
		keyName  SignatureKeyName
		expected func(test *IdentityProviderTest) string
	}{
		{"None", NoSignatureKeyName, func(*IdentityProviderTest) string { return "" }},
		{"KeyID", SignatureKeyNameKeyID, func(*IdentityProviderTest) string { return issuanceKeyID }},
		{"CertificateSubject", SignatureKeyNameCertificateSubject, func(test *IdentityProviderTest) string {
			return test.Certificate.Subject.String()
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			test.Config().SigningKeys[0].ID = issuanceKeyID
			issuanceFor(test, ServiceProviderIssuance{SignatureKeyName: tc.keyName})

			responseEl, responseXML, id := issuanceSSO(t, test)

			responseSignature, assertionSignature, _ := issuanceSignatures(t, &test.SP, responseEl)

			expected := tc.expected(test)
			require.NotEmpty(t, test.Certificate.Subject.String())

			for _, signature := range []*etree.Element{responseSignature, assertionSignature} {
				assert.Equal(t, issuanceKeyInfo(t, signature), issuanceExpectedKeyInfo(expected))
			}

			if expected != "" {
				keyName := responseSignature.FindElement("./KeyInfo/KeyName")
				assert.Equal(t, keyName.NamespaceURI(), xmlutil.XMLDSigNamespace)
				assert.Equal(t, keyName.Text(), expected)
			}

			issuanceAccept(t, &test.SP, responseXML, []string{id})
		})
	}
}

func TestIssuanceSignatureKeyNameForOtherMessages(t *testing.T) {
	test := issuanceTestIDP(t)
	test.Config().SigningKeys[0].ID = issuanceKeyID
	issuanceFor(test, ServiceProviderIssuance{SignatureKeyName: SignatureKeyNameKeyID})

	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil)

	signingContext, err := test.IDP.signingContextFor(r, test.SP.Metadata(context.Background()))
	require.NoError(t, err)
	assert.Equal(t, signingContext.KeyName, issuanceKeyID)

	for _, metadata := range []*EntityDescriptor{nil, {EntityID: "https://other.example.com/metadata"}} {
		signingContext, err = test.IDP.signingContextFor(r, metadata)
		require.NoError(t, err)
		assert.Empty(t, signingContext.KeyName)
	}
}

func TestIssuanceSignatureKeyNameRefusesWhatCannotBeSent(t *testing.T) {
	testCases := []struct {
		name         string
		keyName      SignatureKeyName
		keyID        string
		emptySubject bool
	}{
		{"KeyIDOfKeyWithoutID", SignatureKeyNameKeyID, "", false},
		{"EmptyCertificateSubject", SignatureKeyNameCertificateSubject, issuanceKeyID, true},
		{"Unknown", SignatureKeyName(7), issuanceKeyID, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			test.Config().SigningKeys[0].ID = tc.keyID

			if tc.emptySubject {
				certificate := *test.Config().SigningKeys[0].Certificate
				certificate.Subject = pkix.Name{}
				test.Config().SigningKeys[0].Certificate = &certificate
			}

			issuanceFor(test, ServiceProviderIssuance{SignatureKeyName: tc.keyName})

			w := serveSSO(test, replayPostRequest(signedPostBody(t, &test.SP, nil), nil))
			assert.NotEqual(t, w.Code, http.StatusOK)
			assert.NotContains(t, w.Body.String(), "SAMLResponse")

			r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil)

			_, err := test.IDP.signingContextFor(r, test.SP.Metadata(context.Background()))
			assert.Error(t, err)
		})
	}
}

func TestDefaultIssuancePolicyCopiesOneTimeUseAndKeyName(t *testing.T) {
	test := issuanceTestIDP(t)
	test.Config().SigningKeys[0].ID = issuanceKeyID

	issuance, err := DefaultIssuancePolicy{ServiceProviders: map[string]ServiceProviderIssuance{
		spConfig(&test.SP).MetadataURL.String(): {IncludeOneTimeUse: true, SignatureKeyName: SignatureKeyNameCertificateSubject},
	}}.Issuance(t.Context(), IssuanceRequest{ServiceProviderMetadata: test.SP.Metadata(context.Background())})
	require.NoError(t, err)
	assert.True(t, issuance.IncludeOneTimeUse)
	assert.Equal(t, issuance.SignatureKeyName, SignatureKeyNameCertificateSubject)

	issuance, err = DefaultIssuancePolicy{}.Issuance(t.Context(), IssuanceRequest{ServiceProviderMetadata: test.SP.Metadata(context.Background())})
	require.NoError(t, err)
	assert.False(t, issuance.IncludeOneTimeUse)
	assert.Equal(t, issuance.SignatureKeyName, NoSignatureKeyName)

	assert.Nil(t, oneTimeUse(Issuance{}))
	assert.Equal(t, oneTimeUse(Issuance{IncludeOneTimeUse: true}), &OneTimeUse{})
}

func issuanceKeyInfo(t *testing.T, signature *etree.Element) []string {
	t.Helper()

	require.True(t, signature != nil, "no signature")

	keyInfo := signature.SelectElement("KeyInfo")
	require.True(t, keyInfo != nil, "the signature has no KeyInfo")

	children := keyInfo.ChildElements()
	tags := make([]string, 0, len(children))

	for _, child := range children {
		tags = append(tags, child.Tag)
	}

	return tags
}

func issuanceExpectedKeyInfo(keyName string) []string {
	if keyName == "" {
		return []string{"X509Data"}
	}

	return []string{"KeyName", "X509Data"}
}
