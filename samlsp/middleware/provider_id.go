// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"context"
	"errors"
	"fmt"

	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/samlsp"
)

// serviceProviderID returns the entity ID of the service provider, which is the URL of its metadata if it has no other.
func serviceProviderID(ctx context.Context, sp *samlsp.Provider) string {
	return samlcore.FirstSet(sp.Config.GetEntityID(ctx), samlcore.UrlString(sp.Config.GetMetadataURL(ctx)))
}

// identityProviderID returns the entity ID of the identity provider of the service provider, also if its metadata has
// expired, as that doesn't change who it is.
func identityProviderID(ctx context.Context, sp *samlsp.Provider) (string, error) {
	metadata, err := sp.Store.GetIdentityProviderMetadata(ctx)
	if err != nil {
		return "", fmt.Errorf("cannot get the metadata of the identity provider: %w", err)
	}

	if metadata == nil {
		return "", errors.New("the service provider has no metadata of the identity provider")
	}

	return metadata.EntityID, nil
}
