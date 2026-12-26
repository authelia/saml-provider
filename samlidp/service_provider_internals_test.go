// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/x509"
	"net/url"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/sphook"
	"authelia.com/provider/saml/samlsp"
)

func spValidateSignature(ctx context.Context, sp *samlsp.Provider, el *etree.Element) error {
	return sphook.Of(sp).ValidateSignature(ctx, el)
}

func spIDPSigningCerts(ctx context.Context, sp *samlsp.Provider) ([]*x509.Certificate, error) {
	return sphook.Of(sp).IDPSigningCerts(ctx)
}

func spParseArtifactResponse(ctx context.Context, sp *samlsp.Provider, artifactResponseEl *etree.Element, possibleRequestIDs []string, artifactRequestID string, now time.Time, currentURL url.URL) (*saml.Assertion, error) {
	return sphook.Of(sp).ParseArtifactResponse(ctx, artifactResponseEl, possibleRequestIDs, artifactRequestID, now, currentURL)
}

func spPostSOAP(ctx context.Context, sp *samlsp.Provider, location string, envelope *etree.Element, kind *saml.StatusError) ([]byte, error) {
	return sphook.Of(sp).PostSOAP(ctx, location, envelope, kind)
}

func spCheckReplay(ctx context.Context, sp *samlsp.Provider, assertion *saml.Assertion) error {
	return sphook.Of(sp).CheckReplay(ctx, assertion)
}

func spElementDecrypter(ctx context.Context, sp *samlsp.Provider, covered bool) (samlcore.ElementDecrypter, error) {
	return sphook.Of(sp).ElementDecrypter(ctx, covered)
}

func spIDPElementEncrypter(ctx context.Context, sp *samlsp.Provider) (*samlcore.ElementEncrypter, error) {
	return sphook.Of(sp).IDPElementEncrypter(ctx)
}

func spMessageSigningContext(ctx context.Context, sp *samlsp.Provider, destination string) (*dsig.SigningContext, error) {
	return sphook.Of(sp).MessageSigningContext(ctx, destination)
}

func spSignsAuthnRequests(ctx context.Context, sp *samlsp.Provider) bool {
	return sphook.Of(sp).SignsAuthnRequests(ctx)
}

func spCurrentReplayStore(ctx context.Context, sp *samlsp.Provider) (saml.ReplayStore, error) {
	return sphook.Of(sp).CurrentReplayStore(ctx)
}
