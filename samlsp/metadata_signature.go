// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"

	"authelia.com/provider/saml/internal/samlcore"
)

// SignedMetadata returns the metadata of the service provider as an XML document whose EntityDescriptor has an
// enveloped signature by Key (SAMLMeta §3), as that of samlidp.Provider.SignedMetadata does. It is signed with
// SignatureMethod, or if that is empty with RSA with SHA-256, or ECDSA with the hash matching the curve of the key. The
// document isn't cached, so it is signed again for every call.
//
// It returns an error if the keys for encryption are not valid, see CheckEncryptionKeys, as an identity provider might
// send assertions in plaintext if it were given metadata without one.
func (sp *Provider) SignedMetadata(ctx context.Context) ([]byte, error) {
	// ASVS v5.0.0-16.5.3: keys that aren't valid are an error, and not a reason to have assertions sent in plaintext.
	if err := sp.CheckEncryptionKeys(ctx); err != nil {
		return nil, err
	}

	signingContext, err := sp.defaultSigningContext(ctx)
	if err != nil {
		return nil, err
	}

	return samlcore.SignMetadata(sp.Metadata(ctx), signingContext)
}
