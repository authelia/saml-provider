// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"crypto"
	"errors"
	"fmt"
	"time"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/cryptosigner"
	"authelia.com/provider/jose/jwt"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/rsakey"
)

// JWTSessionCodec implements SessionCoded to encode and decode Sessions from
// the corresponding JWT.
//
// MISS ASVS v5.0.0-7.3.1: a session must end after a time of inactivity, but it lasts for MaxAge whether or not it is
// used, as the token doesn't record its use.
type JWTSessionCodec struct {
	SigningMethod jose.SignatureAlgorithm
	Audience      string
	Issuer        string
	Key           crypto.Signer

	// MaxAge is how long a session lasts, unless the identity provider ends it sooner. See IgnoreSessionNotOnOrAfter.
	MaxAge time.Duration

	// IgnoreSessionNotOnOrAfter keeps a session for MaxAge whatever the SessionNotOnOrAfter of the assertion says, although
	// SAMLProf §4.1.4.3 (errata E26) says that a session SHOULD be discarded once that time is reached. The user then stays
	// logged in after the identity provider has said that the session is over. Only set it for one that states a time
	// which is of no use, such as that at which the assertion expires.
	IgnoreSessionNotOnOrAfter bool

	// Clock gives the time that a token is issued at and must be valid at. If it is nil, it is that of the system.
	Clock saml.Clock
}

// New creates a Session from the SAML assertion. It lasts for MaxAge, or until the earliest SessionNotOnOrAfter of the
// AuthnStatements if that is sooner (SAMLProf §4.1.4.3). The error if that has passed matches ErrSessionExpired.
//
// The returned Session is a JWTSessionClaims.
//
// ASVS v5.0.0-7.2.2, v5.0.0-7.3.2: the token is made anew for each session, which has an absolute maximum lifetime.
//
// ASVS v5.0.0-7.6.1: it ends no later than the identity provider says, unless IgnoreSessionNotOnOrAfter is set.
func (c JWTSessionCodec) New(assertion *saml.Assertion) (Session, error) {
	now := clockTime(c.Clock)

	expires := now.Add(c.MaxAge)
	if end := earliestSessionEnd(assertion); end != nil && end.Before(expires) && !c.IgnoreSessionNotOnOrAfter {
		if !end.After(now) {
			return nil, fmt.Errorf("%w: the assertion has the SessionNotOnOrAfter %s", ErrSessionExpired, end.Format(time.RFC3339))
		}

		expires = end.Time
	}

	claims := JWTSessionClaims{
		SAMLSession: true,
		Audience:    jwt.Audience{c.Audience},
		Issuer:      c.Issuer,
		IssuedAt:    jwt.NewNumericDate(now),
		Expiry:      jwt.NewNumericDate(expires),
		NotBefore:   jwt.NewNumericDate(now)}

	if sub := assertion.Subject; sub != nil {
		if nameID := sub.NameID; nameID != nil {
			claims.Subject = nameID.Value
		}
	}

	claims.SAML = NewSAMLSession(assertion, now)

	claims.Attributes = map[string][]string{}

	for _, attributeStatement := range assertion.AttributeStatements {
		for _, attr := range attributeStatement.Attributes {
			claimName := attr.FriendlyName
			if claimName == "" {
				claimName = attr.Name
			}

			for _, value := range attr.Values {
				claims.Attributes[claimName] = append(claims.Attributes[claimName], value.Value)
			}
		}
	}

	// add SessionIndex to claims Attributes.
	for _, authnStatement := range assertion.AuthnStatements {
		claims.Attributes[claimNameSessionIndex] = append(claims.Attributes[claimNameSessionIndex],
			authnStatement.SessionIndex)
	}

	return claims, nil
}

// earliestSessionEnd returns the earliest SessionNotOnOrAfter of assertion, or nil if it has none.
func earliestSessionEnd(assertion *saml.Assertion) *saml.RelaxedTime {
	var earliest *saml.RelaxedTime

	for _, statement := range assertion.AuthnStatements {
		if end := statement.SessionNotOnOrAfter; end != nil && (earliest == nil || end.Before(earliest.Time)) {
			earliest = end
		}
	}

	return earliest
}

// Encode returns a serialized version of the Session.
//
// The provided session must be a JWTSessionClaims, otherwise this
// function will panic.
func (c JWTSessionCodec) Encode(s Session) (string, error) {
	claims := s.(JWTSessionClaims) // this will panic if you pass the wrong kind of session.

	return signJWT(c.SigningMethod, c.Key, claims)
}

// Decode parses the serialized session that may have been returned by Encode
// and returns a Session. The error for one that has expired matches ErrSessionExpired.
//
// ASVS v5.0.0-9.2.2: a token of a tracked request, which has the same key, isn't accepted as a session.
func (c JWTSessionCodec) Decode(signed string) (Session, error) {
	claims := JWTSessionClaims{}

	err := verifyJWT(clockTime(c.Clock), signed, c.SigningMethod, c.Key, c.Audience, c.Issuer, &claims, &claims.Claims)

	switch {
	case errors.Is(err, jwt.ErrExpired):
		return nil, fmt.Errorf("%w: %w", ErrSessionExpired, err)
	case err != nil:
		return nil, err
	}

	if !claims.SAMLSession {
		return nil, errors.New("expected saml-session")
	}

	// New gives every session with a subject its SAML details. A logout can't end one without them, such as one from
	// before they were added, and would still be answered with Success.
	if claims.SAML == nil && claims.Subject != "" {
		return nil, errors.New("the session doesn't have the details that a logout ends it by")
	}

	return claims, nil
}

// SAMLSession implements RevocableSessionCodec. The session must be a JWTSessionClaims, or it panics.
func (c JWTSessionCodec) SAMLSession(session Session) *SAMLSession {
	return session.(JWTSessionClaims).SAML
}

// SessionLifetime implements RevocableSessionCodec. It is MaxAge.
func (c JWTSessionCodec) SessionLifetime() time.Duration {
	return c.MaxAge
}

// JWTSessionClaims represents the JWT claims in the encoded session.
//
// DEFAULT MISS ASVS v5.0.0-14.3.3: a cookie must not have sensitive data in it other than the token, but this one has
// the NameID and every attribute of the user, signed but not encrypted. A SessionCodec that encrypts them, or a
// SessionProvider that keeps them, meets it.
type JWTSessionClaims struct {
	jwt.Claims
	Attributes  Attributes `json:"attr"`
	SAMLSession bool       `json:"saml-session"`

	// SAML is what the identity provider knows the session by, or nil if the assertion had no NameID.
	SAML *SAMLSession `json:"saml,omitempty"`
}

// GetAttributes implements SessionWithAttributes. It returns the SAMl attributes.
func (c JWTSessionClaims) GetAttributes() Attributes {
	return c.Attributes
}

// Attributes is a map of attributes provided in the SAML assertion.
type Attributes map[string][]string

// Get returns the first attribute named `key` or an empty string if
// no such attributes is present.
func (a Attributes) Get(key string) string {
	if a == nil {
		return ""
	}

	v := a[key]
	if len(v) == 0 {
		return ""
	}

	return v[0]
}

func signJWT(alg jose.SignatureAlgorithm, key crypto.Signer, claims any) (string, error) {
	if err := rsakey.Check(key.Public()); err != nil {
		return "", err
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: cryptosigner.Opaque(key)}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}

	return jwt.Signed(signer).Claims(claims).Serialize()
}

// verifyJWT verifies the token at now, and unmarshals its claims into dest, which claims is a part of.
//
// ASVS v5.0.0-9.1.1, v5.0.0-9.1.3: the signature is verified with the key of the service provider, whatever key the
// token names.
//
// ASVS v5.0.0-9.1.2: only the one asymmetric algorithm that tokens are signed with is accepted.
//
// ASVS v5.0.0-9.2.1, v5.0.0-9.2.3: the validity period and the audience are held to.
func verifyJWT(now time.Time, signed string, alg jose.SignatureAlgorithm, key crypto.Signer, audience, issuer string, dest any, claims *jwt.Claims) error {
	if err := rsakey.Check(key.Public()); err != nil {
		return err
	}

	token, err := jwt.ParseSigned(signed, []jose.SignatureAlgorithm{alg})
	if err != nil {
		return err
	}

	if err = token.Claims(key.Public(), dest); err != nil {
		return err
	}

	return claims.ValidateWithLeeway(jwt.Expected{
		Issuer:      issuer,
		AnyAudience: jwt.Audience{audience},
		Time:        now,
	}, 0)
}

var (
	_ RevocableSessionCodec = JWTSessionCodec{}
	_ Session               = JWTSessionClaims{}
)
