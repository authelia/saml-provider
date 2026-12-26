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

	for name, value := range map[string]string{
		"empty":             "",
		"not base64":        strings.Repeat("!", len(valid)),
		"short":             base64.StdEncoding.EncodeToString(raw[:43]),
		"long":              base64.StdEncoding.EncodeToString(append(bytes.Clone(raw), 0)),
		"SAML 1.1 type 1":   retyped(0x00, 0x01),
		"SAML 1.1 type 2":   retyped(0x00, 0x02),
		"type 0x0400":       retyped(0x04, 0x00),
		"url encoding":      base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 44)),
		"surrounding space": " " + valid[1:],
		"line break":        valid[:30] + "\n" + valid[31:],
		"unpadded":          strings.TrimRight(valid, "=") + "A",
		"noncanonical bits": valid[:len(valid)-2] + "B=",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseArtifact(value)
			assert.True(t, err != nil, "%q was parsed", value)
		})
	}
}
