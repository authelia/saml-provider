// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"fmt"

	"authelia.com/provider/saml"
)

// CheckRelayStateLength returns an error if relayState is longer than saml.MaxRelayStateLength (SAMLBind §3.4.3).
func CheckRelayStateLength(relayState string) error {
	if len(relayState) > saml.MaxRelayStateLength {
		return fmt.Errorf("%w: it has %d bytes, and at most %d are allowed", saml.ErrRelayStateTooLong, len(relayState), saml.MaxRelayStateLength)
	}

	return nil
}
