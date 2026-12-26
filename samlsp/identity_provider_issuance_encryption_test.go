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
)

func TestIssuanceEncryptionArtifact(t *testing.T) {
	t.Run("the Response of the ArtifactResponse", func(t *testing.T) {
		test, _ := artifactTestIDP(t)
		issuanceFor(test, issuanceLegacyEncryption)

		artifact, _ := issueTestArtifact(t, test, &test.SP)
		r, _ := artifactResolvePost(t, &test.SP, artifact, nil)

		envelope := soapTestParseResponse(t, serveArtifactResolution(test, r))

		encryptedAssertion := envelope.FindElement("./Body/ArtifactResponse/Response/EncryptedAssertion")
		assert.Equal(t, issuanceEncryptionOf(t, encryptedAssertion), issuanceLegacyEncrypted)

		_, err := spDecryptElement(context.Background(), &test.SP, reparse(t, encryptedAssertion))
		assert.NoError(t, err)
	})

	t.Run("end to end", func(t *testing.T) {
		test, logs := artifactTestIDP(t)
		issuanceFor(test, issuanceLegacyEncryption)

		artifactEndToEnd(t, test, logs)
	})
}

func issuanceEncryptionOf(t *testing.T, encryptedEl *etree.Element) negotiated {
	t.Helper()

	require.True(t, encryptedEl != nil, "there is no encrypted element")

	contentMethod := encryptedEl.FindElement("./EncryptedData/EncryptionMethod")
	keyMethod := encryptedEl.FindElement("./EncryptedData/KeyInfo/EncryptedKey/EncryptionMethod")
	require.True(t, contentMethod != nil && keyMethod != nil)

	got := negotiated{
		content:      contentMethod.SelectAttrValue("Algorithm", ""),
		keyTransport: keyMethod.SelectAttrValue("Algorithm", ""),
	}

	if el := keyMethod.FindElement("./DigestMethod"); el != nil {
		got.digest = el.SelectAttrValue("Algorithm", "")
	}

	if el := keyMethod.FindElement("./MGF"); el != nil {
		got.mgf = el.SelectAttrValue("Algorithm", "")
	}

	return got
}
