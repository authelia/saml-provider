// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"
)

func FuzzDecrypt(f *testing.F) {
	paths, err := filepath.Glob("testdata/crashers/*")
	require.NoError(f, err)
	require.NotEmpty(f, paths)

	for _, path := range paths {
		data, err := os.ReadFile(path)
		require.NoError(f, err)

		f.Add(data)
	}

	f.Fuzz(func(_ *testing.T, data []byte) {
		doc := etree.NewDocument()
		if err := doc.ReadFromBytes(data); err != nil || doc.Root() == nil {
			return
		}

		_, _ = Decrypt(testKey, doc.Root())
	})
}
