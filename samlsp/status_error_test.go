// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"github.com/beevik/etree"

	"authelia.com/provider/saml"
)

func testStatusDetail(text string) *etree.Element {
	el := etree.NewElement("ex:Reason")
	el.CreateAttr("xmlns:ex", "https://example.com/ns/status")
	el.SetText(text)

	return el
}

func statusDetailChildren(status saml.Status) []*etree.Element {
	if status.StatusDetail == nil {
		return nil
	}

	return status.StatusDetail.Children
}
