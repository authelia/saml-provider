// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"authelia.com/provider/saml"
)

// EndpointResponseLocation returns the location of endpoint which receives responses, SAMLMeta §2.2.2.
func EndpointResponseLocation(endpoint saml.Endpoint) string {
	if endpoint.ResponseLocation != "" {
		return endpoint.ResponseLocation
	}

	return endpoint.Location
}
