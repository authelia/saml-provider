// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"encoding/xml"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestIDPSessionNotOnOrAfterOmittedByDefault(t *testing.T) {
	req, err := sessionNotOnOrAfterAssertion(t, false, &saml.Session{ID: "f00d", NameID: "alice", ExpireTime: fixtureNow.Add(time.Hour)})
	require.NoError(t, err)
	assert.Nil(t, req.Assertion.AuthnStatements[0].SessionNotOnOrAfter)
}

func TestIDPSessionNotOnOrAfterExpiredSessionWhenNotIncluded(t *testing.T) {
	_, err := sessionNotOnOrAfterAssertion(t, false, &saml.Session{ID: "f00d", NameID: "alice", ExpireTime: fixtureNow.Add(-time.Hour)})
	assert.NoError(t, err)
}

func TestIDPSessionNotOnOrAfter(t *testing.T) {
	expire := fixtureNow.Add(time.Hour)
	req, err := sessionNotOnOrAfterAssertion(t, true, &saml.Session{ID: "f00d", NameID: "alice", ExpireTime: expire})
	require.NoError(t, err)

	got := req.Assertion.AuthnStatements[0].SessionNotOnOrAfter
	require.NotNil(t, got)
	assert.True(t, got.Equal(expire), "SessionNotOnOrAfter=%s", got)
}

func TestIDPSessionNotOnOrAfterZeroExpireTime(t *testing.T) {
	req, err := sessionNotOnOrAfterAssertion(t, true, &saml.Session{ID: "f00d", NameID: "alice"})
	require.NoError(t, err)
	assert.Nil(t, req.Assertion.AuthnStatements[0].SessionNotOnOrAfter)
}

func TestIDPSessionNotOnOrAfterExpiredSession(t *testing.T) {
	testCases := []struct {
		name string
		have time.Duration
	}{
		{name: "ExpiresNow", have: 0},
		{name: "AlreadyExpired", have: -time.Second},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := sessionNotOnOrAfterAssertion(t, true, &saml.Session{ID: "f00d", NameID: "alice", ExpireTime: fixtureNow.Add(tc.have)})
			assert.ErrorContains(t, err, "session expired")
			assert.Nil(t, req.Assertion)
		})
	}
}

func TestIDPSessionNotOnOrAfterIsUTC(t *testing.T) {
	zone := time.FixedZone("UTC+10", 10*60*60)
	expire := fixtureNow.Add(time.Hour).In(zone)
	req, err := sessionNotOnOrAfterAssertion(t, true, &saml.Session{ID: "f00d", NameID: "alice", ExpireTime: expire})
	require.NoError(t, err)

	statement := req.Assertion.AuthnStatements[0]
	assert.Equal(t, statement.SessionNotOnOrAfter.Location(), time.UTC)

	const want = "2015-12-01T02:57:09Z"
	assert.Equal(t, statement.Element().SelectAttrValue("SessionNotOnOrAfter", ""), want)
	buf, err := xml.Marshal(&statement)
	require.NoError(t, err)
	assert.Contains(t, string(buf), `SessionNotOnOrAfter="`+want+`"`)
}

func TestIDPSessionNotOnOrAfterParsedBySP(t *testing.T) {
	expire := fixtureNow.Add(time.Hour)
	req, err := sessionNotOnOrAfterAssertion(t, true, &saml.Session{ID: "f00d", NameID: "alice", ExpireTime: expire})
	require.NoError(t, err)

	el, err := req.Assertion.Element()
	require.NoError(t, err)

	doc := etree.NewDocument()
	doc.SetRoot(el)
	buf, err := doc.WriteToBytes()
	require.NoError(t, err)

	var parsed saml.Assertion
	require.NoError(t, xml.Unmarshal(buf, &parsed))
	got := parsed.AuthnStatements[0].SessionNotOnOrAfter
	require.NotNil(t, got)
	assert.True(t, got.Equal(expire), "SessionNotOnOrAfter=%s", got)
}

func sessionNotOnOrAfterAssertion(t *testing.T, include bool, session *saml.Session) (*AuthnRequest, error) {
	t.Helper()
	test := NewIdentityProviderTest(t, applyKey)
	test.Config().IncludeSessionNotOnOrAfter = include
	req, err := hardeningValidate(test, hardeningRequest(`ID="id-1"`, testNow(), hardeningIssuer))
	require.NoError(t, err)

	return req, DefaultAssertionMaker{}.MakeAssertion(context.Background(), req, session)
}
