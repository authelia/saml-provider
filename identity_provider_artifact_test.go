// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // The SourceID of an artifact is a SHA-1 hash.
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestArtifactString(t *testing.T) {
	artifact := Artifact{EndpointIndex: 0x0102, SourceID: ArtifactSourceID("https://idp.example.com/saml/metadata")}
	for i := range artifact.MessageHandle {
		artifact.MessageHandle[i] = byte(0xa0 + i)
	}

	sourceID := sha1.Sum([]byte("https://idp.example.com/saml/metadata")) //nolint:gosec // As above.
	assert.Equal(t, artifact.SourceID, sourceID)

	buf, err := base64.StdEncoding.DecodeString(artifact.String())
	require.NoError(t, err)

	require.Len(t, buf, 44)
	assert.Equal(t, buf[:4], []byte{0x00, 0x04, 0x01, 0x02})
	assert.Equal(t, buf[4:24], sourceID[:])
	assert.Equal(t, buf[24:], artifact.MessageHandle[:])

	parsed, err := ParseArtifact(artifact.String())
	require.NoError(t, err)
	assert.Equal(t, parsed, artifact)
}

func TestParseArtifactRejects(t *testing.T) {
	valid := Artifact{SourceID: ArtifactSourceID("https://idp.example.com/saml/metadata")}.String()

	raw, err := base64.StdEncoding.DecodeString(valid)
	require.NoError(t, err)

	retyped := func(first, second byte) string {
		buf := bytes.Clone(raw)
		buf[0], buf[1] = first, second

		return base64.StdEncoding.EncodeToString(buf)
	}

	testCases := []struct {
		name string
		have string
	}{
		{name: "Empty", have: ""},
		{name: "NotBase64", have: strings.Repeat("!", len(valid))},
		{name: "Short", have: base64.StdEncoding.EncodeToString(raw[:43])},
		{name: "Long", have: base64.StdEncoding.EncodeToString(append(bytes.Clone(raw), 0))},
		{name: "SAML11Type1", have: retyped(0x00, 0x01)},
		{name: "SAML11Type2", have: retyped(0x00, 0x02)},
		{name: "Type0x0400", have: retyped(0x04, 0x00)},
		{name: "URLEncoding", have: base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 44))},
		{name: "SurroundingSpace", have: " " + valid[1:]},
		{name: "LineBreak", have: valid[:30] + "\n" + valid[31:]},
		{name: "Unpadded", have: strings.TrimRight(valid, "=") + "A"},
		{name: "NoncanonicalBits", have: valid[:len(valid)-2] + "B="},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseArtifact(tc.have)
			assert.True(t, err != nil, "%q was parsed", tc.have)
		})
	}
}
