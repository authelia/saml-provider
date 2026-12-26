// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"authelia.com/provider/saml"
)

// EntityExtensions returns the Extensions of the entity, which it makes if there is none.
func EntityExtensions(m *saml.EntityDescriptor) *saml.Extensions {
	if m.Extensions == nil {
		m.Extensions = &saml.Extensions{}
	}

	return m.Extensions
}
