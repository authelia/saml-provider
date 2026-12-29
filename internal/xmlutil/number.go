// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlutil

import (
	"strconv"
	"strings"
)

// ParseUnsignedShort returns the value of an xs:unsignedShort, in which "01" and " 1 " are 1. The plus sign is only in
// the lexical space of XSD 1.1, and not of the XSD 1.0 that SAML uses, but there is only one number "+1" can mean.
//
// ASVS v5.0.0-1.4.2: the range of a number has to be validated so that it can't overflow, and one that isn't of 16 bits
// is an error.
func ParseUnsignedShort(value string) (int, error) {
	number, err := strconv.ParseUint(strings.TrimPrefix(TrimXMLSpace(value), "+"), 10, 16)

	return int(number), err
}
