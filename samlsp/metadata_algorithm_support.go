// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"slices"

	"authelia.com/provider/saml"
)

// identityProviderRole returns the role of the identity provider with metadata that has an endpoint at location, which
// a message is sent to: an IDPSSODescriptor, an AttributeAuthorityDescriptor or an AuthnAuthorityDescriptor. message is
// the name of the element that is sent, if it is known: for a location that more than one kind of role has, an
// AttributeQuery is for an AttributeAuthorityDescriptor and an AuthnQuery for an AuthnAuthorityDescriptor, and anything
// else for an IDPSSODescriptor. If no role has the location, or it is empty, it is the first IDPSSODescriptor, or nil
// if there is none.
func identityProviderRole(metadata *saml.EntityDescriptor, location, message string) *saml.RoleDescriptor {
	kinds := []func(*saml.EntityDescriptor, string) *saml.RoleDescriptor{singleSignOnRoleAt, attributeAuthorityRoleAt, authnAuthorityRoleAt}

	switch message {
	case "AttributeQuery":
		kinds = []func(*saml.EntityDescriptor, string) *saml.RoleDescriptor{attributeAuthorityRoleAt, singleSignOnRoleAt, authnAuthorityRoleAt}
	case "AuthnQuery":
		kinds = []func(*saml.EntityDescriptor, string) *saml.RoleDescriptor{authnAuthorityRoleAt, singleSignOnRoleAt, attributeAuthorityRoleAt}
	}

	if location != "" {
		for _, kind := range kinds {
			if role := kind(metadata, location); role != nil {
				return role
			}
		}
	}

	if len(metadata.IDPSSODescriptors) == 0 {
		return nil
	}

	return &metadata.IDPSSODescriptors[0].RoleDescriptor
}

// endpointAt returns whether one of services is at location, or has its responses sent there.
func endpointAt(location string, services ...[]saml.Endpoint) bool {
	return slices.ContainsFunc(slices.Concat(services...), func(endpoint saml.Endpoint) bool {
		return endpoint.Location == location || endpoint.ResponseLocation == location
	})
}

// singleSignOnRoleAt returns the first IDPSSODescriptor of metadata that has an endpoint at location, or nil.
func singleSignOnRoleAt(metadata *saml.EntityDescriptor, location string) *saml.RoleDescriptor {
	for i := range metadata.IDPSSODescriptors {
		role := &metadata.IDPSSODescriptors[i]

		resolves := slices.ContainsFunc(role.ArtifactResolutionServices, func(endpoint saml.IndexedEndpoint) bool {
			return endpoint.Location == location
		})

		if resolves || endpointAt(location, role.SingleSignOnServices, role.SingleLogoutServices, role.ManageNameIDServices, role.NameIDMappingServices, role.AssertionIDRequestServices) {
			return &role.RoleDescriptor
		}
	}

	return nil
}

// attributeAuthorityRoleAt returns the first AttributeAuthorityDescriptor of metadata that has an endpoint at
// location, or nil.
func attributeAuthorityRoleAt(metadata *saml.EntityDescriptor, location string) *saml.RoleDescriptor {
	for i := range metadata.AttributeAuthorityDescriptors {
		if role := &metadata.AttributeAuthorityDescriptors[i]; endpointAt(location, role.AttributeServices, role.AssertionIDRequestServices) {
			return &role.RoleDescriptor
		}
	}

	return nil
}

// authnAuthorityRoleAt returns the first AuthnAuthorityDescriptor of metadata that has an endpoint at location, or
// nil.
func authnAuthorityRoleAt(metadata *saml.EntityDescriptor, location string) *saml.RoleDescriptor {
	for i := range metadata.AuthnAuthorityDescriptors {
		if role := &metadata.AuthnAuthorityDescriptors[i]; endpointAt(location, role.AuthnQueryServices, role.AssertionIDRequestServices) {
			return &role.RoleDescriptor
		}
	}

	return nil
}
