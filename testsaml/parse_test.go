// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package testsaml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseRedirect(t *testing.T) {
	testCases := []struct {
		name     string
		have     int
		expected string
	}{
		{name: "AtTheLimit", have: 65536},
		{name: "OverTheLimit", have: 65537, expected: "uncompress limit exceeded"},
	}

	parsers := map[string]func(*url.URL) ([]byte, error){"SAMLRequest": ParseRedirectRequest, "SAMLResponse": ParseRedirectResponse}

	for _, tc := range testCases {
		for parameter, parse := range parsers {
			t.Run(tc.name+"/"+parameter, func(t *testing.T) {
				message := bytes.Repeat([]byte("a"), tc.have)

				var deflated bytes.Buffer

				w, err := flate.NewWriter(&deflated, flate.BestCompression)
				require.NoError(t, err)

				_, err = w.Write(message)
				require.NoError(t, err)
				require.NoError(t, w.Close())

				actual, err := parse(&url.URL{RawQuery: url.Values{parameter: {base64.StdEncoding.EncodeToString(deflated.Bytes())}}.Encode()})
				if tc.expected != "" {
					require.ErrorContains(t, err, tc.expected)

					return
				}

				require.NoError(t, err)
				assert.Equal(t, message, actual)
			})
		}
	}
}
