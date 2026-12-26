// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"

	"authelia.com/provider/saml/internal/samlcore"
)

// CheckRelayState returns an error that matches ErrRelayStateTooLong if relayState is too long to be sent with a
// request of the service provider, unless AllowLongRelayState is set. It isn't for the RelayState of a response, which
// must be that of the request (SAMLBind §3.1.1).
func (sp *Provider) CheckRelayState(ctx context.Context, relayState string) error {
	if sp != nil && sp.Config.GetAllowLongRelayState(ctx) {
		return nil
	}

	return samlcore.CheckRelayStateLength(relayState)
}
