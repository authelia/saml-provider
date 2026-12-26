// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package golden

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPath(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)

	module := filepath.Dir(filepath.Dir(wd))

	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{
			name:     "ShouldReturnFileOfModuleForPackageWithoutTestdata",
			have:     "keys/idp_cert.pem",
			expected: filepath.Join(module, "testdata", "keys/idp_cert.pem"),
		},
		{
			name:     "ShouldReturnAbsolutePathAsItIs",
			have:     filepath.Join(wd, "other.pem"),
			expected: filepath.Join(wd, "other.pem"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, Path(tc.have))
		})
	}

	assert.NotEmpty(t, Get(t, "keys/idp_cert.pem"))
}
