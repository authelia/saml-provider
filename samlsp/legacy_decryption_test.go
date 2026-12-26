// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSPMetadataListsLegacyAlgorithmsLast(t *testing.T) {
	test := NewIdentityProviderTest(t, applyKey)
	spConfig(&test.SP).ContentEncryptionMethods = []string{tripleDES, aes128CBC, aes128GCM}
	spConfig(&test.SP).KeyTransportMethods = []string{rsaPKCS1v15, rsaOAEP}
	spConfig(&test.SP).KeyTransportDigestMethods = []string{digestSHA256}

	descriptor := encryptionKeyDescriptor(test.SP.Metadata(context.Background()))
	require.NotNil(t, descriptor)
	assert.Equal(t, []string{aes128GCM, aes128CBC, tripleDES, rsaOAEP, rsaPKCS1v15}, encryptionMethodAlgorithms(descriptor))
	assert.NotNil(t, descriptor.EncryptionMethods[3].DigestMethod)
	assert.Nil(t, descriptor.EncryptionMethods[4].DigestMethod)
}
