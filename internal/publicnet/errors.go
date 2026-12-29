// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package publicnet

import (
	"errors"
)

// ErrNotPublic is an address that is not public.
var ErrNotPublic = errors.New("the address is not public, and the default HTTP client only connects to those that are: set an HTTPClient to reach it")
