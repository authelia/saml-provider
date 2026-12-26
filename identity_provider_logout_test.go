// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLogoutRequestSessionIndexes(t *testing.T) {
	request := LogoutRequest{
		ID:             "id",
		Version:        "2.0",
		IssueInstant:   RelaxedTime{Time: testNow()},
		NameID:         &NameID{Value: "alice"},
		SessionIndexes: []SessionIndex{{Value: "one"}, {Value: "two"}},
	}
	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	buf, err := doc.WriteToBytes()
	require.NoError(t, err)
	assert.Equal(t, strings.Count(string(buf), "<samlp:SessionIndex"), 2)

	var parsed LogoutRequest
	require.NoError(t, xml.Unmarshal(buf, &parsed))
	assert.Equal(t, parsed.SessionIndexes, request.SessionIndexes)

	const assertionNamespace = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id" Version="2.0"><saml:SessionIndex>wrong</saml:SessionIndex></samlp:LogoutRequest>`

	parsed = LogoutRequest{}
	require.NoError(t, xml.Unmarshal([]byte(assertionNamespace), &parsed))
	assert.Len(t, parsed.SessionIndexes, 0)
}
