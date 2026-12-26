// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"
)

func scopingInt(v int) *int { return &v }

func scopingXML(t *testing.T, el *etree.Element) string {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el)

	x, err := doc.WriteToString()
	require.NoError(t, err)

	return x
}
