// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestIssuanceSignatureKeyNameForOtherMessages(t *testing.T) {
	test := issuanceTestIDP(t)
	test.Config().SigningKeys[0].ID = issuanceKeyID
	issuanceFor(test, ServiceProviderIssuance{SignatureKeyName: saml.SignatureKeyNameKeyID})

	r := httptest.NewRequest(http.MethodGet, "https://idp.example.com/saml/slo", nil)

	signingContext, err := test.IDP.signingContextFor(r, test.SP.Metadata(context.Background()))
	require.NoError(t, err)
	assert.Equal(t, signingContext.KeyName, issuanceKeyID)

	for _, metadata := range []*saml.EntityDescriptor{nil, {EntityID: "https://other.example.com/metadata"}} {
		signingContext, err = test.IDP.signingContextFor(r, metadata)
		require.NoError(t, err)
		assert.Empty(t, signingContext.KeyName)
	}
}

func TestIssuanceSignatureKeyNameRefusesWhatCannotBeSent(t *testing.T) {
	testCases := []struct {
		name             string
		haveKeyName      saml.SignatureKeyName
		haveKeyID        string
		haveEmptySubject bool
	}{
		{"KeyIDOfKeyWithoutID", saml.SignatureKeyNameKeyID, "", false},
		{"EmptyCertificateSubject", saml.SignatureKeyNameCertificateSubject, issuanceKeyID, true},
		{"Unknown", saml.SignatureKeyName(7), issuanceKeyID, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := issuanceTestIDP(t)
			test.Config().SigningKeys[0].ID = tc.haveKeyID

			if tc.haveEmptySubject {
				certificate := *test.Config().SigningKeys[0].Certificate
				certificate.Subject = pkix.Name{}
				test.Config().SigningKeys[0].Certificate = &certificate
			}

			issuanceFor(test, ServiceProviderIssuance{SignatureKeyName: tc.haveKeyName})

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
		spConfig(&test.SP).MetadataURL.String(): {IncludeOneTimeUse: true, SignatureKeyName: saml.SignatureKeyNameCertificateSubject},
	}}.Issuance(t.Context(), IssuanceRequest{ServiceProviderMetadata: test.SP.Metadata(context.Background())})
	require.NoError(t, err)
	assert.True(t, issuance.IncludeOneTimeUse)
	assert.Equal(t, issuance.SignatureKeyName, saml.SignatureKeyNameCertificateSubject)

	issuance, err = DefaultIssuancePolicy{}.Issuance(t.Context(), IssuanceRequest{ServiceProviderMetadata: test.SP.Metadata(context.Background())})
	require.NoError(t, err)
	assert.False(t, issuance.IncludeOneTimeUse)
	assert.Equal(t, issuance.SignatureKeyName, saml.NoSignatureKeyName)

	assert.Nil(t, oneTimeUse(Issuance{}))
	assert.Equal(t, oneTimeUse(Issuance{IncludeOneTimeUse: true}), &saml.OneTimeUse{})
}
