// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package base64binary

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecode(t *testing.T) {
	decoded, err := Decode(" QUJD\n\tREVG\r\n ")
	require.NoError(t, err)
	assert.Equal(t, []byte("ABCDEF"), decoded)

	for _, value := range []string{"QUJD REVG", "QUJD REVG", "QUJD\fREVG", "QUJD\vREVG"} {
		_, err = Decode(value)
		assert.Error(t, err, "%q", value)
	}
}

func TestRemoveWhiteSpace(t *testing.T) {
	assert.Equal(t, "QUJDREVG", RemoveWhiteSpace(" QUJD\n\tREVG\r\n "))
	assert.Equal(t, "QUJD REVG", RemoveWhiteSpace("QUJD REVG"))
	assert.Equal(t, "", RemoveWhiteSpace(" \n\t\r"))
}
