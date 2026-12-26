// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package golden provides helpers for tests which compare against or load files in the testdata directory of the
// package under test.
package golden

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Path returns the path to the named file in the testdata directory.
func Path(filename string) string {
	if filepath.IsAbs(filename) {
		return filename
	}

	return filepath.Join(directory(), filename)
}

// directory returns the testdata directory of the package under test, or that of the module if the package has none,
// so that the packages of the module which are tested with the same files don't each have a copy of them.
func directory() string {
	found.Do(func() {
		if info, err := os.Stat(local); err == nil && info.IsDir() {
			return
		}

		dir, err := os.Getwd()
		if err != nil {
			return
		}

		for {
			if _, err = os.Stat(filepath.Join(dir, "go.mod")); err == nil {
				testdata = filepath.Join(dir, local)

				return
			}

			parent := filepath.Dir(dir)
			if parent == dir {
				return
			}

			dir = parent
		}
	})

	return testdata
}

// Get returns the contents of the named file in the testdata directory, failing the test if it can't be read.
func Get(t testing.TB, filename string) []byte {
	t.Helper()

	data, err := os.ReadFile(Path(filename))
	require.NoError(t, err)

	return data
}

// Assert checks that actual matches the contents of the named file in the testdata directory, ignoring the
// difference between CRLF and LF line endings. When the test is run with -test.update-golden the file is
// overwritten with actual instead.
func Assert(t testing.TB, actual string, filename string, msgAndArgs ...any) bool {
	t.Helper()

	if *update {
		require.NoError(t, os.WriteFile(Path(filename), []byte(actual), 0o600))
	}

	expected := Get(t, filename)

	return assert.Equal(t, string(crlf(expected)), string(crlf([]byte(actual))), msgAndArgs...)
}

func crlf(in []byte) []byte {
	return bytes.ReplaceAll(in, []byte("\r\n"), []byte("\n"))
}
