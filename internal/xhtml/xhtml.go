// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xhtml

// Page returns the page with the content of body, which must be valid there.
func Page(body []byte) []byte {
	page := make([]byte, 0, len(Head)+len(body)+len(Foot))
	page = append(page, Head...)
	page = append(page, body...)

	return append(page, Foot...)
}
