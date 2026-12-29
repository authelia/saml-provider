// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"crypto"
	"fmt"
	"time"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"

	"authelia.com/provider/saml"
)

// JWTTrackedRequestCodec encodes TrackedRequests as signed JWTs.
type JWTTrackedRequestCodec struct {
	SigningMethod jose.SignatureAlgorithm
	Audience      string
	Issuer        string
	MaxAge        time.Duration
	Key           crypto.Signer

	// Clock gives the time that a token is issued at and must be valid at. If it is nil, it is that of the system.
	Clock saml.Clock
}

// JWTTrackedRequestClaims represents the JWT claims for a tracked request.
type JWTTrackedRequestClaims struct {
	jwt.Claims
	TrackedRequest
	SAMLAuthnRequest bool `json:"saml-authn-request"`
}

// Encode returns an encoded string representing the TrackedRequest.
func (s JWTTrackedRequestCodec) Encode(value TrackedRequest) (string, error) {
	now := clockTime(s.Clock)
	claims := JWTTrackedRequestClaims{
		Audience:         jwt.Audience{s.Audience},
		Expiry:           jwt.NewNumericDate(now.Add(s.MaxAge)),
		IssuedAt:         jwt.NewNumericDate(now),
		Issuer:           s.Issuer,
		NotBefore:        jwt.NewNumericDate(now), // TODO(ross): correct for clock skew.
		Subject:          value.Index,
		TrackedRequest:   value,
		SAMLAuthnRequest: true,
	}

	return signJWT(s.SigningMethod, s.Key, claims)
}

// Decode returns a Tracked request from an encoded string.
//
// ASVS v5.0.0-9.1.1, v5.0.0-9.2.1, v5.0.0-9.2.3: the signature, the validity period and the audience of the token are
// verified before it is used.
//
// ASVS v5.0.0-9.2.2: a session token isn't accepted as one of a tracked request.
func (s JWTTrackedRequestCodec) Decode(signed string) (*TrackedRequest, error) {
	claims := JWTTrackedRequestClaims{}

	err := verifyJWT(clockTime(s.Clock), signed, s.SigningMethod, s.Key, s.Audience, s.Issuer, &claims, &claims.Claims)
	if err != nil {
		return nil, err
	}

	if !claims.SAMLAuthnRequest {
		return nil, fmt.Errorf("expected saml-authn-request")
	}

	claims.Index = claims.Subject

	return &claims.TrackedRequest, nil
}

var (
	_ TrackedRequestCodec = JWTTrackedRequestCodec{}
)
