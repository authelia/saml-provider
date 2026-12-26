// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto"
	"crypto/x509"
	"net/http"
)

// DecryptionKeyConfigProvider configures the keys that service providers encrypt to.
type DecryptionKeyConfigProvider interface {
	// GetEncryptionCertificate returns the EncryptionCertificate, as samlidp.Config describes.
	GetEncryptionCertificate(ctx context.Context) *x509.Certificate

	// GetEncryptionKey returns the EncryptionKey, as samlidp.Config describes.
	GetEncryptionKey(ctx context.Context) crypto.PrivateKey

	// GetDecryptionKeys returns the DecryptionKeys, as samlidp.Config describes.
	GetDecryptionKeys(ctx context.Context) []DecryptionKey
}

// HTTPClientConfigProvider configures the client for requests to service providers.
type HTTPClientConfigProvider interface {
	// GetHTTPClient returns the HTTPClient, as samlidp.Config describes.
	GetHTTPClient(ctx context.Context) *http.Client
}
