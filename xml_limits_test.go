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
		"sp/artifact_response.xml",
		"xsw/one.b64",
		"metadata/sp_extensions.xml",
		"metadata/sp_parse.xml",
		"responses/secureworks/multiple_assertions_response.xml",
	} {
		data := golden.Get(t, name)
		if decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(data))); err == nil {
			data = decoded
		}

		assert.NoError(t, xmlrv.Validate(data), name)
	}
}
