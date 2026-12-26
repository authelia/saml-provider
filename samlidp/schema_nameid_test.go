// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"github.com/beevik/etree"
)

func childTags(el *etree.Element) []string {
	children := el.ChildElements()
	tags := make([]string, 0, len(children))

	for _, child := range children {
		tags = append(tags, child.Tag)
	}

	return tags
}
