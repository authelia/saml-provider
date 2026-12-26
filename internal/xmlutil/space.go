// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlutil

import (
	"strings"
)

// TrimXMLSpace returns s without the white space around it.
func TrimXMLSpace(s string) string {
	return strings.Trim(s, XMLWhiteSpace)
}
