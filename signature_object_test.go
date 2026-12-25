// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
		{name: "ShouldRefuseObject", have: func(signature *etree.Element) { signature.CreateElement("ds:Object").SetText("unsigned") }, expected: ErrInvalidSignature},
		{name: "ShouldRefuseEmptyObject", have: func(signature *etree.Element) { signature.CreateElement("ds:Object") }, expected: ErrInvalidSignature},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)

			response, err := (&ServiceProvider{
				Clock: testClock{}, EntityID: f.sp.IDPMetadata.EntityID, Key: f.key, Certificate: f.cert,
				IDPMetadata: f.sp.IDPMetadata, SignatureMethod: dsig.RSASHA256SignatureMethod,
			}).MakeLogoutResponse(f.sp.SloURL.String(), "id-request")
			require.NoError(t, err)

			el := mustRootElement(elementBytes(t, response.Element()))
			tc.have(el.FindElement("./Signature"))

			_, err = f.sp.verifySignature(mustRootElement(elementBytes(t, el)))
			if tc.expected != nil {
				assert.ErrorIs(t, err, tc.expected)

				return
			}

			assert.NoError(t, err)
		})
	}
}
