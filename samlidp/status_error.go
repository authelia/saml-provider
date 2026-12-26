// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"errors"

	"authelia.com/provider/saml"
)

// statusErrorOr returns the StatusError in the chain of err, as ToStatusError does, or if there is none a copy
// of fallback with err as its cause and its text as the debug message.
func statusErrorOr(err error, fallback *saml.StatusError) *saml.StatusError {
	if _, ok := errors.AsType[*saml.StatusError](err); ok {
		return saml.ToStatusError(err)
	}

	return fallback.WithDebugError(err)
}
