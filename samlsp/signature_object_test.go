// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
)

func TestSignatureObjectIsRefused(t *testing.T) {
	testCases := []struct {
		name     string
		have     func(signature *etree.Element)
		expected error
	}{
		// SAMLCore §5.4.5 (errata E91).
		{name: "ShouldAcceptWithoutObject", have: func(*etree.Element) {}},
		{name: "ShouldRefuseObject", have: func(signature *etree.Element) { signature.CreateElement("ds:Object").SetText("unsigned") }, expected: saml.ErrInvalidSignature},
		{name: "ShouldRefuseEmptyObject", have: func(signature *etree.Element) { signature.CreateElement("ds:Object") }, expected: saml.ErrInvalidSignature},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)

			response, err := (&Provider{Store: &Store{
				IDPMetadata: spStore(&f.sp).IDPMetadata,
			}, Config: &Config{
				Clock:           testClock{},
				EntityID:        spStore(&f.sp).IDPMetadata.EntityID,
				Key:             f.key,
				Certificate:     f.cert,
				SignatureMethod: dsig.RSASHA256SignatureMethod,
			}}).MakeLogoutResponse(context.Background(), spConfig(&f.sp).SloURL.String(), "id-request")
			require.NoError(t, err)

			el := mustRootElement(elementBytes(t, response.Element()))
			tc.have(el.FindElement("./Signature"))

			_, err = f.sp.verifySignature(context.Background(), mustRootElement(elementBytes(t, el)))
			if tc.expected != nil {
				assert.ErrorIs(t, err, tc.expected)

				return
			}

			assert.NoError(t, err)
		})
	}
}
