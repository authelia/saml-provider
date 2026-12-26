// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"net/url"

	"authelia.com/provider/saml/samlidp"
)

type logoutIdentityKey struct{}

type logoutIdentityConfig struct {
	*samlidp.Config
	logoutURLs             map[string]url.URL
	parallelLogoutPolicies map[string]samlidp.ParallelLogoutPolicy
}

func (c *logoutIdentityConfig) GetEntityID(ctx context.Context) string {
	if identity, ok := ctx.Value(logoutIdentityKey{}).(string); ok {
		return identity
	}

	return c.Config.GetEntityID(ctx)
}

func (c *logoutIdentityConfig) GetLogoutURL(ctx context.Context) url.URL {
	if identity, ok := ctx.Value(logoutIdentityKey{}).(string); ok {
		if logoutURL, ok := c.logoutURLs[identity]; ok {
			return logoutURL
		}
	}

	return c.Config.GetLogoutURL(ctx)
}

func (c *logoutIdentityConfig) GetParallelLogoutPolicy(ctx context.Context) samlidp.ParallelLogoutPolicy {
	if identity, ok := ctx.Value(logoutIdentityKey{}).(string); ok {
		if policy, ok := c.parallelLogoutPolicies[identity]; ok {
			return policy
		}
	}

	return c.Config.GetParallelLogoutPolicy(ctx)
}
