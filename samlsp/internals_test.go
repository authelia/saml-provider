// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
)

func spElementDecrypter(ctx context.Context, sp *Provider, covered bool) (samlcore.ElementDecrypter, error) {
	return sp.elementDecrypter(ctx, covered)
}

func spIDPElementEncrypter(ctx context.Context, sp *Provider) (*samlcore.ElementEncrypter, error) {
	return sp.idpElementEncrypter(ctx)
}

func spMessageSigningContext(ctx context.Context, sp *Provider, destination string) (*dsig.SigningContext, error) {
	return sp.messageSigningContext(ctx, destination)
}

func spSignsAuthnRequests(ctx context.Context, sp *Provider) bool {
	return sp.signsAuthnRequests(ctx)
}
