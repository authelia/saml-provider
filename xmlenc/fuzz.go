// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlenc

import (
	"github.com/beevik/etree"
)

// Fuzz is the go-fuzz fuzzing function.
func Fuzz(data []byte) int {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(data); err != nil {
		return 0
	}

	if doc.Root() == nil {
		return 0
	}

	if _, err := Decrypt(testKey, doc.Root()); err != nil {
		return 0
	}

	return 1
}
