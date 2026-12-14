package saml

import (
	"context"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/xmlrv"
)

// metadataNamespace is the namespace of the elements of SAML metadata.
const metadataNamespace = "urn:oasis:names:tc:SAML:2.0:metadata"

// SignedMetadata returns the metadata of the identity provider as an XML document whose EntityDescriptor has an
// enveloped signature by the first of the keys that the identity provider signs with (SAMLMeta §3), so that it can be published over a
// channel which doesn't authenticate it, or added to a federation which checks who signed it. The signature
// refers to the ID of the EntityDescriptor, which is random for each call (SAMLMeta §3.1.2), and is its first
// child, as the schema requires. The document isn't cached, so it is signed again for every call. It returns an
// error if MetadataInfo is not valid, see MetadataInfo.Validate.
func (idp *IdentityProvider) SignedMetadata(ctx context.Context) ([]byte, error) {
	if err := idp.checkMetadataInfo(ctx); err != nil {
		return nil, err
	}

	// The keys are read once, by the exchange, so that the metadata always publishes the key that it is signed with.
	exchange := &signingExchange{}

	signingContext, err := idp.defaultSigningContext(ctx, exchange)
	if err != nil {
		return nil, err
	}

	return signMetadata(idp.metadata(ctx, exchange.configured), signingContext)
}

// SignedMetadata returns the metadata of the service provider as an XML document whose EntityDescriptor has an
// enveloped signature by Key (SAMLMeta §3), as that of IdentityProvider.SignedMetadata does. It is signed with
// SignatureMethod, or if that is empty with RSA with SHA-256, or ECDSA with the hash matching the curve of the key. The
// document isn't cached, so it is signed again for every call.
//
// It returns an error if the keys for encryption are not valid, see CheckEncryptionKeys, as an identity provider might
// send assertions in plaintext if it were given metadata without one.
func (sp *ServiceProvider) SignedMetadata() ([]byte, error) {
	if err := sp.CheckEncryptionKeys(); err != nil {
		return nil, err
	}

	signingContext, err := sp.defaultSigningContext()
	if err != nil {
		return nil, err
	}

	return signMetadata(sp.Metadata(), signingContext)
}

// signMetadata returns metadata as an XML document with an enveloped signature, and gives it the random ID that the
// signature refers to.
func signMetadata(metadata *EntityDescriptor, signingContext *dsig.SigningContext) ([]byte, error) {
	metadata.ID = fmt.Sprintf("id-%x", randomBytes(20))

	buf, err := xml.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return nil, err
	}

	doc := etreeutils.NewDocument()
	if err = doc.ReadFromBytes(buf); err != nil {
		return nil, err
	}

	signed, err := signingContext.SignEnveloped(doc.Root())
	if err != nil {
		return nil, err
	}

	// SignEnveloped appends the signature, but the schema puts it before every other child of the
	// EntityDescriptor. The enveloped signature transform removes it wherever it is, so the digest is unchanged.
	last := len(signed.Child) - 1
	signature := signed.Child[last]
	signed.RemoveChildAt(last)
	signed.InsertChildAt(0, signature)

	doc.SetRoot(signed)

	return doc.WriteToBytes()
}

// MetadataVerifier verifies the signature of metadata from a source that doesn't authenticate it, such as the
// aggregate of a federation or metadata fetched over plain http, before it is parsed with
// ParseServiceProviderMetadata or ParseServiceProvidersMetadata. ParseIdentityProviderMetadata and the resolvers are given
// one, and use it themselves.
type MetadataVerifier struct {
	// Certificates are the certificates that the metadata may be signed with. Only the key of a certificate is
	// used, as SAMLMetaIOP §2.5.1 treats a certificate as a container for a key, so the metadata may hold another
	// certificate for the same key. One that is expired or not yet valid verifies nothing, and there is no setting
	// to ignore that: unlike a key in metadata, nothing else bounds how long a key given here is trusted.
	Certificates []*x509.Certificate

	// MaxValidity, when it isn't zero, refuses metadata which has no validUntil, or whose validUntil is further
	// than MaxValidity in the future. Signed metadata that never expires can be replayed with a key that has
	// since been withdrawn (SAMLMetaIOP §2.7), so a federation sets it to bound how old the metadata may be.
	//
	// MaxClockSkew is allowed for in both checks of the validUntil (SAML2Int SDP-G01): metadata is refused as
	// expired once its validUntil is MaxClockSkew ago, and as valid for too long if its validUntil is further
	// than MaxValidity and MaxClockSkew ahead.
	MaxValidity time.Duration

	// MaxClockSkew is how far the clock of the publisher of the metadata may be behind or ahead. Zero means
	// three minutes, or the MaxClockSkew of the resolver or the IdentityProviderMetadataOptions that the verifier
	// is used by, and a negative value means none.
	MaxClockSkew time.Duration

	// Clock gives the time that the metadata and the Certificates must be valid at. Nil means the clock of the
	// system, or the Clock of the resolver or the IdentityProviderMetadataOptions that the verifier is used by.
	Clock Clock

	// SignatureMethods and DigestMethods list the identifiers of the signature algorithms the metadata may be
	// signed with, and of the digest algorithms the Reference of the signature may name. They are the
	// IdentityProvider fields of the same names: empty means every supported algorithm but those of SHA-1, an
	// algorithm that is not supported is an error, and metadata signed with one that isn't listed is refused.
	SignatureMethods []string
	DigestMethods    []string

	// RequireExclusiveCanonicalization is the IdentityProvider field of the same name: when it is set, the
	// signature of the metadata must use exclusive canonicalization (SAMLCore §5.4.3 and §5.4.4, which SAMLMeta
	// §3.1 has metadata follow), and is refused otherwise.
	RequireExclusiveCanonicalization bool
}

// withDefaults returns a copy of v with the MaxClockSkew and the Clock if it has none of its own, as v belongs to the
// caller.
func (v *MetadataVerifier) withDefaults(maxClockSkew time.Duration, clock Clock) *MetadataVerifier {
	verifier := *v

	if verifier.MaxClockSkew == 0 {
		verifier.MaxClockSkew = maxClockSkew
	}

	if verifier.Clock == nil {
		verifier.Clock = clock
	}

	return &verifier
}

// Verify verifies the signature on the root element of metadata, an EntityDescriptor or an
// EntitiesDescriptor, with any of the certificates, and returns the XML that it covers. Only what Verify returns
// is authenticated, so that is what must be parsed, and never data.
//
// SAMLMeta §3.1 is followed strictly: the root element must have an ID, and a signature as its child with a
// single reference, to that ID. Signatures on elements within the root are ignored, as the one on the root covers
// them. Metadata whose validUntil has passed is refused.
func (v *MetadataVerifier) Verify(data []byte) ([]byte, error) {
	if len(v.Certificates) == 0 {
		return nil, errors.New("no certificates to verify the metadata with")
	}

	policy, err := newSignaturePolicy("MetadataVerifier", v.SignatureMethods, v.DigestMethods, v.RequireExclusiveCanonicalization)
	if err != nil {
		return nil, err
	}

	// The signature and the validUntil are checked at one time.
	now := clockTime(v.Clock)
	policy.clock = FixedClock(now)

	if err := xmlrv.Validate(data); err != nil {
		return nil, err
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(data); err != nil {
		return nil, err
	}

	root := doc.Root()
	if root == nil || root.NamespaceURI() != metadataNamespace || (root.Tag != "EntityDescriptor" && root.Tag != "EntitiesDescriptor") {
		return nil, errors.New("metadata must be an EntityDescriptor or an EntitiesDescriptor")
	}

	// The signature is held to SAMLMeta §3.1 by dsig, as every signature is: it must be the only one that is a
	// child of the root, with a single Reference, to the ID of the root.
	verified, err := verifyEnvelopedSignature(root, certificateVerificationKeys(v.Certificates), policy)
	if errors.Is(err, dsig.ErrMissingSignature) {
		return nil, fmt.Errorf("metadata is not signed: %w", err)
	} else if err != nil {
		return nil, fmt.Errorf("cannot verify the signature of the metadata: %w", err)
	}

	if err = v.checkValidUntil(verified, now); err != nil {
		return nil, err
	}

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

	skew := newClockSkew(v.MaxClockSkew)

	if skew.expiredAt(time.Time(validUntil), now) {
		return errors.New("signed metadata has expired")
	}

	if v.MaxValidity != 0 && skew.validBeyond(time.Time(validUntil), now, v.MaxValidity) {
		return fmt.Errorf("signed metadata is valid for longer than %s", v.MaxValidity)
	}

	return nil
}
