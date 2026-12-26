// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/provider/saml/internal/golden"
	"authelia.com/provider/saml/internal/xmlrv"
)

func TestTestdataWithinXMLLimits(t *testing.T) {
	for _, name := range []string{
		"TestParseXMLArtifactResponse_response",
		"TestXswPermutationOneIsRejected_response",
		"TestMetadataExtensions_sp.xml",
		"TestCanParseMetadata_metadata.xml",
		"TestSPMultipleAssertions",
	} {
		data := golden.Get(t, name)
		if decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(data))); err == nil {
			data = decoded
		}

		assert.NoError(t, xmlrv.Validate(data), name)
	}
}
