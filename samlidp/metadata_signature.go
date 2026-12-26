// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"

	"authelia.com/provider/saml/internal/samlcore"
)

// SignedMetadata returns the metadata of the identity provider as an XML document whose EntityDescriptor has an
// enveloped signature by the first of the keys that the identity provider signs with (SAMLMeta §3), so that it can be
// published over a channel which doesn't authenticate it, or added to a federation which checks who signed it. The
// signature refers to the ID of the EntityDescriptor, which is random for each call (SAMLMeta §3.1.2), and is its first
// child, as the schema requires. The document isn't cached, so it is signed again for every call. It returns an error
// if MetadataInfo is not valid, see MetadataInfo.Validate.
func (idp *Provider) SignedMetadata(ctx context.Context) ([]byte, error) {
	if err := idp.checkMetadataInfo(ctx); err != nil {
		return nil, err
	}

	// The keys are read once, by the exchange, so that the metadata always publishes the key that it is signed with.
	exchange := &signingExchange{}

	signingContext, err := idp.defaultSigningContext(ctx, exchange)
	if err != nil {
		return nil, err
	}

	return samlcore.SignMetadata(idp.metadata(ctx, exchange.configured), signingContext)
}
