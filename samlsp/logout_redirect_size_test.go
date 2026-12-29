// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
)

func TestSPLimitsTheInflatedSizeOfALogoutResponse(t *testing.T) {
	testCases := []struct {
		name     string
		have     int
		expected string
	}{
		{name: "AtTheLimit", have: 64 << 10},
		{name: "OverTheLimit", have: 64<<10 + 1, expected: "uncompress limit exceeded"},
		{name: "FarOverTheLimit", have: 1000 << 10, expected: "uncompress limit exceeded"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutResponseFixture(t)
			f.message = padMessage(t, f.message, tc.have)

			err := privateError(f.validate(f.signed(t, "")))
			if tc.expected == "" {
				require.NoError(t, err)
				return
			}

			require.ErrorIs(t, err, saml.ErrMalformedRequest)
			assert.ErrorContains(t, err, tc.expected)
		})
	}
}

func padMessage(t *testing.T, message string, size int) string {
	t.Helper()

	compressed, err := base64.StdEncoding.DecodeString(message)
	require.NoError(t, err)

	xml, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	require.NoError(t, err)

	var buf bytes.Buffer

	w, err := flate.NewWriter(&buf, flate.BestCompression)
	require.NoError(t, err)
	_, err = w.Write(append(xml, bytes.Repeat([]byte(" "), size-len(xml))...))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	return base64.StdEncoding.EncodeToString(buf.Bytes())
}
