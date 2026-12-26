// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"crypto/x509"
	"net/url"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
)

func spValidateSignature(ctx context.Context, sp *ServiceProvider, el *etree.Element) error {
	return sp.validateSignature(ctx, el)
}

func spIDPSigningCerts(ctx context.Context, sp *ServiceProvider) ([]*x509.Certificate, error) {
	return sp.getIDPSigningCerts(ctx)
}

func spParseArtifactResponse(ctx context.Context, sp *ServiceProvider, artifactResponseEl *etree.Element, possibleRequestIDs []string, artifactRequestID string, now time.Time, currentURL url.URL) (*Assertion, error) {
	return sp.parseArtifactResponse(ctx, artifactResponseEl, possibleRequestIDs, artifactRequestID, now, currentURL)
}

func spPostSOAP(ctx context.Context, sp *ServiceProvider, location string, envelope *etree.Element, kind *StatusError) ([]byte, error) {
	return sp.postSOAP(ctx, location, envelope, kind)
}

func spCheckReplay(ctx context.Context, sp *ServiceProvider, assertion *Assertion) error {
	return sp.checkReplay(ctx, assertion)
}

func spElementDecrypter(ctx context.Context, sp *ServiceProvider, covered bool) (elementDecrypter, error) {
	return sp.elementDecrypter(ctx, covered)
}

func spIDPElementEncrypter(ctx context.Context, sp *ServiceProvider) (*elementEncrypter, error) {
	return sp.idpElementEncrypter(ctx)
}

func spMessageSigningContext(ctx context.Context, sp *ServiceProvider, destination string) (*dsig.SigningContext, error) {
	return sp.messageSigningContext(ctx, destination)
}

func spSignsAuthnRequests(ctx context.Context, sp *ServiceProvider) bool {
	return sp.signsAuthnRequests(ctx)
}

func spCurrentReplayStore(ctx context.Context, sp *ServiceProvider) (ReplayStore, error) {
	current, err := sp.withCurrentIDPMetadata(ctx)
	if err != nil {
		return nil, err
	}

	return current.replayStore(ctx), nil
}
