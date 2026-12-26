// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"encoding/json"
	"encoding/xml"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRelaxedTimeFormat(t *testing.T) {
	rt := time.Date(1981, 02, 03, 14, 15, 16, 17, time.UTC)
	assert.Equal(t, "1981-02-03T14:15:16Z", RelaxedTime{Time: rt}.String())

	buf, err := RelaxedTime{Time: rt}.MarshalText()
	assert.NoError(t, err)
	assert.Equal(t, "1981-02-03T14:15:16Z", string(buf))

	loc, err := time.LoadLocation("America/New_York")
	require.NoError(t, err)

	rt = time.Date(1981, 02, 03, 9, 15, 16, 17, loc)

	assert.Equal(t, "1981-02-03T14:15:16Z", RelaxedTime{Time: rt}.String())
	buf, err = RelaxedTime{Time: rt}.MarshalText()
	assert.NoError(t, err)
	assert.Equal(t, "1981-02-03T14:15:16Z", string(buf))
}

func TestRelaxedTimeMarshalXMLOmitsZero(t *testing.T) {
	type attributes struct {
		XMLName xml.Name     `xml:"a"`
		Set     RelaxedTime  `xml:",attr"`
		Unset   RelaxedTime  `xml:",attr"`
		Pointer *RelaxedTime `xml:",attr,omitempty"`
	}

	buf, err := xml.Marshal(attributes{Set: RelaxedTime{Time: time.Date(2026, 12, 15, 1, 2, 3, 456789000, time.FixedZone("UTC+10", 10*60*60))}})
	require.NoError(t, err)
	assert.Equal(t, `<a Set="2026-12-14T15:02:03.457Z"></a>`, string(buf))

	var parsed attributes

	require.NoError(t, xml.Unmarshal([]byte(`<a Set=" 2026-12-14T15:02:03.457Z " Pointer="2026-12-14T15:02:04Z"></a>`), &parsed))
	assert.True(t, parsed.Set.Equal(time.Date(2026, 12, 14, 15, 2, 3, 457000000, time.UTC)))
	assert.True(t, parsed.Unset.IsZero())
	require.NotNil(t, parsed.Pointer)
	assert.True(t, parsed.Pointer.Equal(time.Date(2026, 12, 14, 15, 2, 4, 0, time.UTC)))
}

func TestRelaxedTimeJSON(t *testing.T) {
	buf, err := json.Marshal(RelaxedTime{Time: time.Date(2026, 12, 15, 1, 2, 3, 456789000, time.UTC)})
	require.NoError(t, err)
	assert.Equal(t, `"2026-12-15T01:02:03.457Z"`, string(buf))

	var parsed RelaxedTime

	require.NoError(t, json.Unmarshal([]byte(`"2026-12-15T01:02:03.457Z"`), &parsed))
	assert.True(t, parsed.Equal(time.Date(2026, 12, 15, 1, 2, 3, 457000000, time.UTC)))
	assert.Error(t, json.Unmarshal([]byte(`"not a time"`), &parsed))
}

func TestRelaxedTimeParse(t *testing.T) {
	{
		var rt RelaxedTime

		err := rt.UnmarshalText([]byte("1981-02-03T14:15:16Z"))
		assert.NoError(t, err)
		assert.Equal(t, RelaxedTime{Time: time.Date(1981, 02, 03, 14, 15, 16, 0, time.UTC)}, rt)
	}
	{
		var rt RelaxedTime

		err := rt.UnmarshalText([]byte("1981-02-03T14:15:16.178901234Z"))
		assert.NoError(t, err)
		assert.Equal(t, RelaxedTime{Time: time.Date(1981, 02, 03, 14, 15, 16, 179000000, time.UTC)}, rt)
	}
	{
		var rt RelaxedTime

		err := rt.UnmarshalText([]byte("1981-02-03T14:15:16.1717Z"))
		assert.NoError(t, err)
		assert.Equal(t, RelaxedTime{Time: time.Date(1981, 02, 03, 14, 15, 16, 172000000, time.UTC)}, rt)
	}
	{
		var rt RelaxedTime

		err := rt.UnmarshalText([]byte("1981-02-03T14:15:16Z04:00"))
		assert.EqualError(t, err, "parsing time \"1981-02-03T14:15:16Z04:00\": extra text: \"04:00\"")
	}
}

func TestElementTimesAreUTC(t *testing.T) {
	loc := time.FixedZone("AEDT", 11*60*60)
	local := time.Date(2026, 11, 19, 8, 0, 0, 123600000, loc)
	localPtr := &RelaxedTime{Time: local}

	const want = "2026-11-18T21:00:00.124Z"

	testCases := []struct {
		name     string
		have     *etree.Element
		expected []string
	}{
		{"LogoutRequest", (&LogoutRequest{IssueInstant: RelaxedTime{Time: local}, NotOnOrAfter: localPtr}).Element(), []string{"IssueInstant", "NotOnOrAfter"}},
		{"AuthnRequest", (&AuthnRequest{IssueInstant: RelaxedTime{Time: local}}).Element(), []string{"IssueInstant"}},
		{"ArtifactResolve", (&ArtifactResolve{IssueInstant: RelaxedTime{Time: local}}).Element(), []string{"IssueInstant"}},
		{"ArtifactResponse", mustElement((&ArtifactResponse{IssueInstant: RelaxedTime{Time: local}}).Element()), []string{"IssueInstant"}},
		{"Response", mustElement((&Response{IssueInstant: RelaxedTime{Time: local}}).Element()), []string{"IssueInstant"}},
		{"Assertion", mustElement((&Assertion{IssueInstant: RelaxedTime{Time: local}}).Element()), []string{"IssueInstant"}},
		{"SubjectConfirmationData", (&SubjectConfirmationData{NotBefore: RelaxedTime{Time: local}, NotOnOrAfter: RelaxedTime{Time: local}}).Element(), []string{"NotBefore", "NotOnOrAfter"}},
		{"Conditions", (&Conditions{NotBefore: RelaxedTime{Time: local}, NotOnOrAfter: RelaxedTime{Time: local}}).Element(), []string{"NotBefore", "NotOnOrAfter"}},
		{"AuthnStatement", (&AuthnStatement{AuthnInstant: RelaxedTime{Time: local}, SessionNotOnOrAfter: localPtr}).Element(), []string{"AuthnInstant", "SessionNotOnOrAfter"}},
		{"LogoutResponse", (&LogoutResponse{IssueInstant: RelaxedTime{Time: local}}).Element(), []string{"IssueInstant"}},
		{"AttributeQuery", (&AttributeQuery{IssueInstant: RelaxedTime{Time: local}}).Element(), []string{"IssueInstant"}},
		{"AuthnQuery", (&AuthnQuery{IssueInstant: RelaxedTime{Time: local}}).Element(), []string{"IssueInstant"}},
		{"AssertionIDRequest", (&AssertionIDRequest{IssueInstant: RelaxedTime{Time: local}}).Element(), []string{"IssueInstant"}},
		{"ManageNameIDRequest", (&ManageNameIDRequest{IssueInstant: RelaxedTime{Time: local}}).Element(), []string{"IssueInstant"}},
		{"ManageNameIDResponse", (&ManageNameIDResponse{IssueInstant: RelaxedTime{Time: local}}).Element(), []string{"IssueInstant"}},
		{"NameIDMappingRequest", (&NameIDMappingRequest{IssueInstant: RelaxedTime{Time: local}}).Element(), []string{"IssueInstant"}},
		{"NameIDMappingResponse", (&NameIDMappingResponse{IssueInstant: RelaxedTime{Time: local}}).Element(), []string{"IssueInstant"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, attr := range tc.expected {
				assert.Equal(t, want, tc.have.SelectAttrValue(attr, ""), attr)
			}
		})
	}
}
