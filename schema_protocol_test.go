// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProtocolHeaderDestinationAndConsent(t *testing.T) {
	const (
		destination = "https://idp.example.com/saml/artifact"
		consent     = "urn:oasis:names:tc:SAML:2.0:consent:obtained"
	)

	testCases := []struct {
		name          string
		haveElement   *etree.Element
		haveUnmarshal func(data []byte) (string, string, error)
	}{
		{
			"LogoutRequest",
			(&LogoutRequest{Destination: destination, Consent: consent}).Element(),
			func(data []byte) (string, string, error) {
				var r LogoutRequest

				err := xml.Unmarshal(data, &r)

				return r.Destination, r.Consent, err
			},
		},
		{
			"ArtifactResolve",
			(&ArtifactResolve{Destination: destination, Consent: consent}).Element(),
			func(data []byte) (string, string, error) {
				var r ArtifactResolve

				err := xml.Unmarshal(data, &r)

				return r.Destination, r.Consent, err
			},
		},
		{
			"ArtifactResponse",
			mustElement((&ArtifactResponse{Destination: destination, Consent: consent}).Element()),
			func(data []byte) (string, string, error) {
				var r ArtifactResponse

				err := xml.Unmarshal(data, &r)

				return r.Destination, r.Consent, err
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, destination, tc.haveElement.SelectAttrValue("Destination", ""))
			assert.Equal(t, consent, tc.haveElement.SelectAttrValue("Consent", ""))

			doc := etree.NewDocument()
			doc.SetRoot(tc.haveElement)
			data, err := doc.WriteToBytes()
			require.NoError(t, err)

			actualDestination, actualConsent, err := tc.haveUnmarshal(data)
			require.NoError(t, err)
			assert.Equal(t, destination, actualDestination)
			assert.Equal(t, consent, actualConsent)
		})
	}
}
