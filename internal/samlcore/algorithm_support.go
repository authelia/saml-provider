// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/sigverify"
)

// DescribeEntitySignaturePolicy lists the algorithms of policy in the Extensions of the entity.
func DescribeEntitySignaturePolicy(m *saml.EntityDescriptor, policy *sigverify.Policy) {
	extensions := EntityExtensions(m)

	extensions.DigestMethods = make([]saml.DigestMethod, 0, len(policy.DigestMethods))
	for _, algorithm := range policy.DigestMethods {
		extensions.DigestMethods = append(extensions.DigestMethods, saml.DigestMethod{Algorithm: algorithm})
	}

	extensions.SigningMethods = make([]saml.SigningMethod, 0, len(policy.SignatureMethods))
	for _, algorithm := range policy.SignatureMethods {
		extensions.SigningMethods = append(extensions.SigningMethods, saml.SigningMethod{Algorithm: algorithm})
	}
}
