// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/samlcore"
)

func mustRootElement(data []byte) *etree.Element {
	el, err := samlcore.RootElement(data)
	if err != nil {
		panic(err)
	}

	return el
}
