// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xhtmltest

const namespace = "http://www.w3.org/1999/xhtml"

// blockElements are the elements used here that XHTML 1.0 Strict allows as children of body and of form. Neither may hold
// text or an input.
var blockElements = []string{"div", "form", "p", "noscript", "script"}
