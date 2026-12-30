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
	"authelia.com/provider/saml/samlsp"
)

func TestServiceProviderValidatesWithOneVersionOfTheMetadata(t *testing.T) {
	other := &saml.EntityDescriptor{EntityID: "https://other.example.org"}

	testCases := []struct {
		name string
		have func(*testing.T) error
	}{
		{name: "Response", have: func(t *testing.T) error {
			test, body := signedResponseForSP(t)
			changeMetadataAfter(&test.SP, 1, other)
			spStore(&test.SP).ReplayStore = newTestReplayStore(0)

			_, err := test.SP.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&test.SP).AcsURL)

			return privateError(err)
		}},
		{name: "LogoutResponseOnHTTPPOST", have: func(t *testing.T) error {
			test := newExpiringIDPTest(t)
			changeMetadataAfter(&test.sp, 1, other)

			return test.validate()
		}},
		{name: "LogoutResponseOnHTTPRedirect", have: func(t *testing.T) error {
			f := newLogoutResponseFixture(t)
			changeMetadataAfter(&f.sp, 1, other)

			return f.validate(f.signed(t, ""))
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.NoError(t, tc.have(t))
		})
	}
}

func TestServiceProviderKeepsItsDefaultReplayStoreWithAMetadataProvider(t *testing.T) {
	test, body := signedResponseForSP(t)
	metadata := spStore(&test.SP).IDPMetadata

	sp := samlsp.Provider{Store: &samlsp.Store{
		IDPMetadataProvider: idpMetadataProviderFunc(func() (*saml.EntityDescriptor, error) {
			return metadata, nil
		}),
	}, Config: &samlsp.Config{
		Clock:                                  testClock{},
		Key:                                    spConfig(&test.SP).Key,
		Certificate:                            spConfig(&test.SP).Certificate,
		MetadataURL:                            spConfig(&test.SP).MetadataURL,
		AcsURL:                                 spConfig(&test.SP).AcsURL,
		IgnoreSigningCertificateValidityPeriod: true,
		MinimumSigningRSAKeySize:               1024,
	}}

	_, err := sp.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&sp).AcsURL)
	require.NoError(t, privateError(err))

	_, err = sp.ParseXMLResponse(context.Background(), []byte(body), []string{"id-request"}, spConfig(&sp).AcsURL)
	assert.Error(t, err)
}

func changeMetadataAfter(sp *samlsp.Provider, reads int, next *saml.EntityDescriptor) {
	current := spStore(sp).IDPMetadata

	spStore(sp).IDPMetadata = nil
	spStore(sp).IDPMetadataProvider = idpMetadataProviderFunc(func() (*saml.EntityDescriptor, error) {
		if reads == 0 {
			return next, nil
		}

		reads--

		return current, nil
	})
}
