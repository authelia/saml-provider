// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"slices"

	"authelia.com/provider/saml"
)

// CheckQueriedAttributes returns an error if the attributes that a query lists are not valid: SAMLCore §2.7.3.1
// requires each to have a Name, and §3.3.2.3 forbids two with the same Name and NameFormat.
func CheckQueriedAttributes(queried []saml.Attribute) error {
	for i, attribute := range queried {
		if attribute.Name == "" {
			return saml.ErrInvalidAttribute.WithDebug("the query lists an attribute with no Name")
		}

		if slices.ContainsFunc(queried[:i], func(other saml.Attribute) bool {
			return other.Name == attribute.Name && cmpAttrNameFormat(other.NameFormat) == cmpAttrNameFormat(attribute.NameFormat)
		}) {
			return saml.ErrInvalidAttribute.WithDebug("the query lists an attribute twice")
		}
	}

	return nil
}

// cmpAttrNameFormat returns nameFormat, or the unspecified format when it is missing (SAMLCore §2.7.3.1 and
// errata E89).
func cmpAttrNameFormat(nameFormat string) string {
	if nameFormat == "" {
		return saml.AttributeNameFormatUnspecified
	}

	return nameFormat
}
