// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/sigverify"
	"authelia.com/provider/saml/internal/timeutil"
	"authelia.com/provider/saml/internal/xmlrv"
	"authelia.com/provider/saml/internal/xmlutil"
)

// MetadataVerifier verifies the signature of metadata from a source that doesn't authenticate it, such as the aggregate
// of a federation or metadata fetched over plain http, before it is parsed with samlidp.ParseServiceProviderMetadata or
// ParseServiceProvidersMetadata. samlsp.ParseIdentityProviderMetadata and the resolvers are given one, and use it
// themselves.
type MetadataVerifier struct {
	// Certificates are the certificates that the metadata may be signed with. Only the key of a certificate is
	// used, as SAMLMetaIOP §2.5.1 treats a certificate as a container for a key, so the metadata may hold another
	// certificate for the same key. One that is expired or not yet valid verifies nothing, and there is no setting
	// to ignore that: unlike a key in metadata, nothing else bounds how long a key given here is trusted.
	//
	// ASVS v5.0.0-9.1.3: keys that signed data is validated with must come from trusted sources that were configured.
	// Only these are used, and never one that the metadata names.
	//
	// MISS ASVS v5.0.0-11.2.3: every primitive must have at least 128 bits of security, but no minimum size of these
	// keys is enforced, so an RSA key of 1024 or 2048 bits is accepted.
	Certificates []*x509.Certificate

	// MaxValidity, when it isn't zero, refuses metadata which has no validUntil, or whose validUntil is further
	// than MaxValidity in the future. Signed metadata that never expires can be replayed with a key that has
	// since been withdrawn (SAMLMetaIOP §2.7), so a federation sets it to bound how old the metadata may be.
	//
	// MaxClockSkew is allowed for in both checks of the validUntil (SAML2Int SDP-G01): metadata is refused as
	// expired once its validUntil is MaxClockSkew ago, and as valid for too long if its validUntil is further
	// than MaxValidity and MaxClockSkew ahead.
	MaxValidity time.Duration

	// MaxClockSkew is how far the clock of the publisher of the metadata may be behind or ahead. Zero means three
	// minutes, or the MaxClockSkew of the resolver or the samlsp.IdentityProviderMetadataOptions that the verifier is
	// used by, and a negative value means none.
	MaxClockSkew time.Duration

	// Clock gives the time that the metadata and the Certificates must be valid at. Nil means the clock of the
	// system, or the Clock of the resolver or the samlsp.IdentityProviderMetadataOptions that the verifier is used by.
	Clock Clock

	// SignatureMethods and DigestMethods list the identifiers of the signature algorithms the metadata may be signed
	// with, and of the digest algorithms the Reference of the signature may name. They are the samlidp.Provider fields
	// of the same names: empty means every supported algorithm but those of SHA-1, an algorithm that is not supported
	// is an error, and metadata signed with one that isn't listed is refused.
	//
	// DEFAULT MISS ASVS v5.0.0-11.6.1: only approved algorithms may verify a signature, and RSASSA-PKCS1-v1_5 is
	// disallowed but accepted by default. List only the methods of ECDSA in SignatureMethods.
	//
	// ASVS v5.0.0-11.4.3: the hash of a signature must resist collisions with at least 256 bits, so SHA-1 is refused
	// unless it is listed.
	SignatureMethods []string
	DigestMethods    []string

	// RequireExclusiveCanonicalization is the samlidp.Provider field of the same name: when it is set, the signature of
	// the metadata must use exclusive canonicalization (SAMLCore §5.4.3 and §5.4.4, which SAMLMeta §3.1 has metadata
	// follow), and is refused otherwise.
	RequireExclusiveCanonicalization bool
}

// Verify verifies the signature on the root element of metadata, an EntityDescriptor or an
// EntitiesDescriptor, with any of the certificates, and returns the XML that it covers. Only what Verify returns
// is authenticated, so that is what must be parsed, and never data.
//
// SAMLMeta §3.1 is followed strictly: the root element must have an ID, and a signature as its child with a
// single reference, to that ID. Signatures on elements within the root are ignored, as the one on the root covers
// them. Metadata whose validUntil has passed is refused.
func (v *MetadataVerifier) Verify(data []byte) ([]byte, error) {
	// ASVS v5.0.0-16.5.3: a failure must not open the control, so without a certificate the metadata is refused rather
	// than not verified.
	if len(v.Certificates) == 0 {
		return nil, errors.New("no certificates to verify the metadata with")
	}

	policy, err := sigverify.NewPolicy("MetadataVerifier", v.SignatureMethods, v.DigestMethods, v.RequireExclusiveCanonicalization)
	if err != nil {
		return nil, err
	}

	// The signature and the validUntil are checked at one time.
	now := timeutil.Now(v.Clock)
	policy.Clock = FixedClock(now)

	// ASVS v5.0.0-1.5.1, v5.0.0-1.5.3: an XML parser must be restrictive, and parsers of the same data must agree on
	// it. A DTD is refused, so there are no entities to resolve, and so is a token that does not survive a round trip.
	if err := xmlrv.Validate(data); err != nil {
		return nil, err
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(data); err != nil {
		return nil, err
	}

	root := doc.Root()
	if root == nil || root.NamespaceURI() != xmlutil.MetadataNamespace || (root.Tag != "EntityDescriptor" && root.Tag != "EntitiesDescriptor") {
		return nil, errors.New("metadata must be an EntityDescriptor or an EntitiesDescriptor")
	}

	// The signature is held to SAMLMeta §3.1 by dsig, as every signature is: it must be the only one that is a
	// child of the root, with a single Reference, to the ID of the root.
	verified, err := sigverify.VerifyEnveloped(root, sigverify.CertificateKeys(v.Certificates), policy)
	if errors.Is(err, dsig.ErrMissingSignature) {
		return nil, fmt.Errorf("metadata is not signed: %w", err)
	} else if err != nil {
		return nil, fmt.Errorf("cannot verify the signature of the metadata: %w", err)
	}

	if err = v.checkValidUntil(verified, now); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-1.5.3: parsers of the same data must read it consistently, so only the element that the signature
	// covers is returned to be parsed again.
	out := etreeutils.NewDocumentWithRoot(verified)

	return out.WriteToBytes()
}

// checkValidUntil returns an error if the validUntil of the verified metadata has passed, or if MaxValidity is set
// and it has none, or one that is too far in the future. MaxClockSkew is allowed for in both directions.
func (v *MetadataVerifier) checkValidUntil(verified *etree.Element, now time.Time) error {
	attr := verified.SelectAttrValue("validUntil", "")
	if attr == "" {
		if v.MaxValidity != 0 {
			return errors.New("signed metadata has no validUntil")
		}

		return nil
	}

	var validUntil RelaxedTime
	if err := validUntil.UnmarshalText([]byte(attr)); err != nil {
		return fmt.Errorf("signed metadata has an invalid validUntil: %w", err)
	}

	skew := timeutil.NewSkew(v.MaxClockSkew)

	if skew.ExpiredAt(validUntil.Time, now) {
		return errors.New("signed metadata has expired")
	}

	if v.MaxValidity != 0 && skew.ValidBeyond(validUntil.Time, now, v.MaxValidity) {
		return fmt.Errorf("signed metadata is valid for longer than %s", v.MaxValidity)
	}

	return nil
}
