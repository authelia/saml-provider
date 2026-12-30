// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bufio"
	"encoding/base64"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestSPComparesTheDestinationWithItsOwnHost(t *testing.T) {
	const acs = "https://sp.example.com/acs"

	testCases := []struct {
		name string
		// have is the target of the request line.
		have        string
		acs         string
		destination string
		expected    bool
	}{
		{name: "OriginForm", have: "/acs", acs: acs, destination: acs, expected: true},
		{name: "OriginFormWithAQuery", have: "/acs?a=1&b=2", acs: acs, destination: acs + "?a=1&b=2", expected: true},
		{name: "OriginFormWithAQueryInAnotherOrder", have: "/acs?b=2&a=1", acs: acs + "?a=1&b=2", destination: acs + "?b=2&a=1", expected: true},
		{name: "OriginFormOfAnotherPath", have: "/internal/acs", acs: acs, destination: acs, expected: true},
		{name: "OriginFormWithAnEscapedPath", have: "/a%2Fb", acs: acs, destination: "https://sp.example.com/a%2Fb", expected: true},
		{name: "AbsoluteForm", have: "https://sp.example.com/acs?a=1", acs: acs, destination: acs + "?a=1", expected: true},
		{name: "AbsoluteFormOfAnotherHost", have: "https://other.example.com/acs", acs: acs, destination: "https://other.example.com/acs"},
		{name: "AbsoluteFormOfAnotherScheme", have: "http://sp.example.com/acs", acs: acs, destination: "http://sp.example.com/acs"},
		{name: "AbsoluteFormOfAnotherPort", have: "https://sp.example.com:8443/acs", acs: acs, destination: "https://sp.example.com:8443/acs"},
		{name: "AbsoluteFormOfAnotherHostForTheSP", have: "https://other.example.com/acs", acs: acs, destination: acs, expected: true},
		{name: "PathThatLooksLikeAHost", have: "//other.example.com/acs", acs: acs, destination: "https://other.example.com/acs"},
		{name: "DestinationWithoutAHost", have: "/acs", acs: acs, destination: "/acs"},
		{name: "AnotherQuery", have: "/acs?a=1", acs: acs, destination: acs + "?a=2"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newLoginResponseTest(t)
			spConfig(test.sp).AcsURL = mustParseURL(tc.acs)
			test.template.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = tc.acs

			response := test.unsignedResponse(t, loginRequestID, test.assertion(t, "id-assertion", loginRequestID))
			response.CreateAttr("Destination", tc.destination)

			body := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(elementDocument(t, test.sign(t, response)))}}.Encode()

			r, err := http.ReadRequest(bufio.NewReader(strings.NewReader("POST " + tc.have + " HTTP/1.1\r\nHost: sp.example.com\r\n" +
				"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body)))
			require.NoError(t, err)
			require.NoError(t, r.ParseForm())

			verified, err := test.sp.ParseResponse(r, []string{loginRequestID})
			if tc.expected {
				require.NoError(t, privateError(err))
				assert.NotNil(t, verified)

				return
			}

			require.ErrorIs(t, err, saml.ErrDestinationMismatch)
			assert.Nil(t, verified)
		})
	}
}
