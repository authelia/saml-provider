// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package sphook has what package samlsp lends to the tests of package samlidp, which verify and decrypt what an
// identity provider issues as a service provider does, so that the API of package samlsp itself has no function that
// is only for tests.
package sphook

import (
	"context"
	"crypto/x509"
	"net/url"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
)

// API is what a service provider does with a message that it keeps to itself.
type API struct {
	// ValidateSignature verifies the signature of the element with the certificates of the identity provider.
	ValidateSignature func(ctx context.Context, el *etree.Element) error

	// IDPSigningCerts returns the certificates that the identity provider signs with.
	IDPSigningCerts func(ctx context.Context) ([]*x509.Certificate, error)

	// ParseArtifactResponse accepts the assertion of an ArtifactResponse.
	ParseArtifactResponse func(ctx context.Context, artifactResponseEl *etree.Element, possibleRequestIDs []string, artifactRequestID string, now time.Time, currentURL url.URL) (*saml.Assertion, error)

	// PostSOAP sends the envelope to the location and returns what answered.
	PostSOAP func(ctx context.Context, location string, envelope *etree.Element, kind *saml.StatusError) ([]byte, error)

	// CheckReplay consumes the ID of the assertion in the replay store.
	CheckReplay func(ctx context.Context, assertion *saml.Assertion) error

	// ElementDecrypter returns what decrypts the elements that are encrypted to the service provider.
	ElementDecrypter func(ctx context.Context, covered bool) (samlcore.ElementDecrypter, error)

	// IDPElementEncrypter returns what encrypts an element to the identity provider.
	IDPElementEncrypter func(ctx context.Context) (*samlcore.ElementEncrypter, error)

	// MessageSigningContext returns what the service provider signs a message to the destination with.
	MessageSigningContext func(ctx context.Context, destination string) (*dsig.SigningContext, error)

	// SignsAuthnRequests returns whether the service provider signs its requests.
	SignsAuthnRequests func(ctx context.Context) bool

	// CurrentReplayStore returns the replay store of the service provider with its current metadata.
	CurrentReplayStore func(ctx context.Context) (saml.ReplayStore, error)
}
