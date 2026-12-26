// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"slices"

	"authelia.com/provider/saml"
)

// cloneProxyRestriction returns a copy of the restriction which shares nothing with it, or nil for nil.
func cloneProxyRestriction(a *saml.ProxyRestriction) *saml.ProxyRestriction {
	if a == nil {
		return nil
	}

	restriction := &saml.ProxyRestriction{Audiences: slices.Clone(a.Audiences)}

	if a.Count != nil {
		restriction.Count = new(*a.Count)
	}

	return restriction
}
