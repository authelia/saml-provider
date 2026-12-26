// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/xmlrv"
)

func TestIDPRefusesMetadataOfAnotherEntity(t *testing.T) {
	test := signatureTestIDP(t)
	test.Store().ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(context.Context, string) (saml.RegisteredServiceProvider, error) {
			return test.SP.Metadata(context.Background()), nil
		},
	}

	require.NoError(t, validatePost(t, test, signedPostBody(t, &test.SP, nil)))
	assert.Empty(t, test.Events.Events())

	err := validatePost(t, test, signedPostBody(t, &test.SP, func(request *saml.AuthnRequest) {
		request.Issuer.Value = "https://SP.example.com/saml2/metadata"
	}))
	require.ErrorIs(t, err, saml.ErrUnknownServiceProvider)

	events := test.Events.Events()
	require.Len(t, events, 1)
	assert.Equal(t, saml.EventMetadataMismatch, events[0].Kind)
	assert.Equal(t, saml.OutcomeWarning, events[0].Outcome)
	assert.Equal(t, "https://SP.example.com/saml2/metadata", events[0].ServiceProvider)
	assert.Contains(t, errorDebug(events[0].Err), spConfig(&test.SP).MetadataURL.String())
}

func TestIDPRefusesMetadataOfAnotherAffiliation(t *testing.T) {
	test := signatureTestIDP(t)
	serviceProviderID := spConfig(&test.SP).MetadataURL.String()

	withAffiliation(test, nil)
	require.NoError(t, test.IDP.checkAffiliation(nil, serviceProviderID, testAffiliationID))

	withAffiliation(test, func(entity *saml.EntityDescriptor) { entity.EntityID = "https://other.example.com/metadata" })
	assert.ErrorIs(t, test.IDP.checkAffiliation(nil, serviceProviderID, testAffiliationID), saml.ErrInvalidNameIDPolicy)
}

func TestIDPRefusesMalformedDocuments(t *testing.T) {
	testCases := []struct {
		name                  string
		haveBefore, haveAfter string
		expected              error
	}{
		{name: "DocumentTypeDeclaration", haveBefore: `<!DOCTYPE a [<!ENTITY b "c">]>`, expected: xmlrv.ErrDirective},
		{name: "SecondRootElement", haveAfter: "<a/>", expected: xmlrv.ErrSecondRoot},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := signatureTestIDP(t)
			body := string(signedPostBody(t, &test.SP, nil))

			err := validatePost(t, test, []byte(tc.haveBefore+body+tc.haveAfter))
			require.ErrorIs(t, err, saml.ErrMalformedRequest)
			assert.Contains(t, errorDebug(err), tc.expected.Error())
		})
	}
}
