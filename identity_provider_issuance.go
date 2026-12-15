package saml

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"authelia.com/provider/saml/internal/dsig"
)

// ResponseSigning is which parts of a successful Response of single sign-on the identity provider signs.
// One of them always is: SAMLProf §4.1.4.5 requires that the assertion or the Response is signed when it is
// delivered through the browser.
type ResponseSigning int

const (
	// SignResponseAndAssertion signs the Response and the Assertion in it. It is the default, and satisfies a
	// service provider which verifies either.
	SignResponseAndAssertion ResponseSigning = iota

	// SignAssertion signs the Assertion and leaves the Response unsigned, for a service provider that can't
	// process a signed Response. A Response without an assertion, which reports an error, is still signed, and so
	// is one that carries ResponseExtensions, which the signature of the assertion doesn't cover.
	SignAssertion

	// SignResponse signs the Response, and the Assertion only if the metadata of the service provider sets
	// WantAssertionsSigned. That is what SAML2Int requires: SDP-IDP09, "successful responses MUST be directly
	// signed using a <ds:Signature> element within the <samlp:Response> element", and SDP-MD01, by which the
	// "optional signing of assertions via the WantAssertionsSigned flag" is taken from metadata alone.
	SignResponse
)

// SignatureKeyName is what the KeyInfo of an XML signature that the identity provider makes for a service provider
// names the key by, in a ds:KeyName beside the certificate (XML Signature §4.4.1), for a service provider that looks
// the key up by its name rather than by its certificate. A signature in the query string of the HTTP-Redirect binding
// has no KeyInfo, and so no KeyName. The KeyName is a hint: XML Signature leaves its meaning to the
// application, and a verifier that follows MetaIOP §2.6.1 trusts only the keys in metadata, as this library does.
type SignatureKeyName int

const (
	// NoSignatureKeyName sends no KeyName. It is the default.
	NoSignatureKeyName SignatureKeyName = iota

	// SignatureKeyNameKeyID sends the SigningKey.ID of the key, which must then not be empty.
	SignatureKeyNameKeyID

	// SignatureKeyNameCertificateSubject sends the subject of the certificate of the key, as the distinguished name
	// that [pkix.Name.String] writes, which follows RFC 2253, for a service provider such as AD FS that identifies a key
	// that way. The subject must then not be empty.
	SignatureKeyNameCertificateSubject
)

// AssertionEncryption is whether the identity provider encrypts an assertion as a whole, as an EncryptedAssertion
// (SAMLCore §2.3.4), for a service provider. It says nothing of the parts of an assertion that are encrypted on
// their own: an EncryptedID or an EncryptedAttribute is sent when the request or the ElementEncryptionPolicy asks
// for one, whatever this is.
type AssertionEncryption int

const (
	// EncryptAssertionWhenPossible encrypts the assertion for a service provider that has an encryption key, and
	// sends it in plaintext to one that has none. It is the default.
	EncryptAssertionWhenPossible AssertionEncryption = iota

	// RequireAssertionEncryption only issues an assertion encrypted. A service provider that has no encryption
	// key is then issued none, in place of an assertion in plaintext (SAML2Int SDP-IDP11). A Response that
	// reports an error has no assertion and is still sent.
	RequireAssertionEncryption

	// NoAssertionEncryption never encrypts the assertion as a whole, although the service provider has an
	// encryption key, for one that can't decrypt an EncryptedAssertion or that wants an assertion it can read with
	// only an EncryptedID or EncryptedAttribute elements in it. The assertion is still signed, after its parts are
	// encrypted (SAMLCore §6.2), and it is still not issued if a part must be encrypted and the encryption key of
	// the service provider is missing or can't be used. That key is not looked at, and the
	// EncryptionKeyEnforcer is not asked about it, when no part is encrypted.
	NoAssertionEncryption
)

// Issuance is how the identity provider issues a Response and its Assertion to a service provider, as an
// IssuancePolicy decides.
type Issuance struct {
	// Sign is which of the Response and the Assertion are signed.
	Sign ResponseSigning

	// SigningKeyID is the ID of the one of IdentityProviderConfig.SigningKeys that the message is signed with. It must
	// be one that signs. Empty, as it is in IssuanceRequest.Defaults, means the one that can be used with the
	// SignatureMethod, as IdentityProviderConfig.SigningKeys describes.
	//
	// A policy that sets it should also set SignatureMethod, as that of IssuanceRequest.Defaults may be for another
	// type of key, or make it empty, which means the first that the metadata of the service provider lists and this
	// key can be used with, or else the first of its SigningKey.SignatureMethods.
	SigningKeyID string

	// SignatureMethod is the identifier of the signature algorithm, such as
	// http://www.w3.org/2001/04/xmldsig-more#rsa-sha256, which must be one that one of
	// IdentityProviderConfig.SigningKeys, or the one that SigningKeyID names, can be used with. Empty without a
	// SigningKeyID means the one of IssuanceRequest.Defaults: the first that the metadata of the service provider lists
	// and the identity provider can sign with, or else the one that the first signing key prefers.
	SignatureMethod string

	// DigestMethod is the identifier of the digest of what is signed, such as
	// http://www.w3.org/2001/04/xmlenc#sha256. Empty means the digest of SignatureMethod, which is SHA-1 for
	// RSA-SHA1, unless the metadata of the service provider lists the digests it supports, and then the first of
	// them that the identity provider uses, which is the one of IssuanceRequest.Defaults. The supported digests
	// are SHA-1, SHA-256, SHA-384 and SHA-512.
	DigestMethod string

	// AssertionLifetime is how long after it is made that the assertion states it is valid, as
	// IdentityProviderConfig.AssertionLifetime describes. Zero means what that gives, and it must not be negative.
	AssertionLifetime time.Duration

	// IncludeSessionNotOnOrAfter is whether the assertion states when the session ends, as
	// IdentityProviderConfig.IncludeSessionNotOnOrAfter describes.
	IncludeSessionNotOnOrAfter bool

	// IncludeOneTimeUse is whether the Conditions of the assertion have a OneTimeUse, which tells the service
	// provider to use the assertion at once and not keep it for later (SAMLCore §2.5.1.5). It is for a service
	// provider that asks for it, as one that receives a bearer assertion already has to refuse it a second time
	// (SAMLProf §4.1.4.5). It is also added to an assertion that answers a query.
	IncludeOneTimeUse bool

	// SignatureKeyName is what the KeyInfo of each signature names the key by. See SignatureKeyName.
	SignatureKeyName SignatureKeyName

	// AdditionalAudiences are further audiences that the AudienceRestriction of the assertion names, after the
	// entity ID of the service provider, for one that is known by a second name or passes the assertion on
	// (SAMLCore §2.5.1.4). None may be empty.
	AdditionalAudiences []string

	// ProxyRestriction is the limit that the Conditions of the assertion put on a service provider which, as a
	// proxy, issues assertions of its own on the basis of this one (SAMLCore §2.5.1.6): a Count of zero forbids
	// that, a larger one allows that many assertions in a row, and Audiences names whom they may be issued to. Nil
	// states no limit. The Count must not be negative, and no audience may be empty.
	//
	// It is what the identity provider permits, and is not taken from the Scoping of the request, whose ProxyCount
	// is how far the request may be passed on and not how far the assertion may be. A proxy that asks with
	// ProxyCount="0" still has to issue its own assertion. A policy that knows the proxy finds the Scoping in
	// IssuanceRequest.AuthnRequest.
	ProxyRestriction *ProxyRestriction

	// ContentEncryptionMethod is the identifier of the block cipher that the assertion, and every other element
	// that the identity provider encrypts for the service provider, is encrypted with, such as
	// http://www.w3.org/2001/04/xmlenc#aes256-cbc. It is used whatever the EncryptionMethods of the key of the
	// service provider list, and must be one that IdentityProviderConfig.ContentEncryptionMethods allows. Empty, as it
	// is in IssuanceRequest.Defaults, means the one negotiated from those EncryptionMethods, as
	// IdentityProviderConfig.ContentEncryptionMethods describes.
	ContentEncryptionMethod string

	// KeyTransportMethod is the identifier of the algorithm that the key of what is encrypted is itself encrypted
	// with, such as http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p. It is used whatever the EncryptionMethods of
	// the key of the service provider list, and must be one that IdentityProviderConfig.KeyTransportMethods allows.
	// Empty, as it is in IssuanceRequest.Defaults, means the one negotiated from those EncryptionMethods, with its
	// digest and mask generation function.
	//
	// It may also be http://www.w3.org/2009/xmlenc11#ECDH-ES, the key agreement that is used for an elliptic curve
	// key, which the Metadata Profile for Algorithm Support §2.3 takes as the same type of algorithm. Each can only
	// be used with its type of key, so a service provider whose key is of the other type is issued nothing.
	KeyTransportMethod string

	// KeyWrapMethod is the identifier of the symmetric key wrap algorithm that wraps the key of what is encrypted
	// when that key is agreed with the elliptic curve key of the service provider by ECDH-ES, such as
	// http://www.w3.org/2001/04/xmlenc#kw-aes256. It must be one that IdentityProviderConfig.KeyWrapMethods allows, and
	// is not used for an RSA key. Empty, as it is in IssuanceRequest.Defaults, means the one negotiated from the
	// EncryptionMethods of the key, as IdentityProviderConfig.KeyWrapMethods describes.
	KeyWrapMethod string

	// KeyTransportDigestMethod is the identifier of the digest of KeyTransportMethod, and KeyTransportMGF that of
	// its mask generation function, such as http://www.w3.org/2009/xmlenc11#mgf1sha256. They are read like the
	// DigestMethod and MGF of an EncryptionMethod in metadata: empty means the default of the algorithm, SHA-1 and
	// MGF1 with SHA-1, RSA-OAEP-MGF1P has no other mask generation function, and each must be one that
	// IdentityProviderConfig.KeyTransportDigestMethods allows. They must be empty if KeyTransportMethod is.
	KeyTransportDigestMethod string
	KeyTransportMGF          string

	// AssertionEncryption is whether the assertion is encrypted as a whole: when the service provider has an
	// encryption key, which is the default, always, so that a service provider with no key is issued no assertion
	// (SAML2Int SDP-IDP11), or never. It applies to every assertion that is issued to the service provider: that
	// of single sign-on on every binding, of the answer to a query, and one that an AssertionIDRequest returns.
	AssertionEncryption AssertionEncryption

	// ResponseExtensions are the protocol extensions that the Response of single sign-on carries in its
	// Extensions (SAMLCore §3.2.2), which the service provider has agreed to, or nil for none. They are sent in
	// both a Response that holds an assertion and one that reports an error, and each must be in a namespace other
	// than those of SAML assertions and protocols. The Response is signed whenever it carries them, whatever Sign
	// says, so that they are covered by a signature. The Response to a query carries none.
	ResponseExtensions *ProtocolExtensions

	// signingKey is the index of the key among those of the exchange, once the issuance is complete. What a policy has
	// in it is never used. It is not the key itself, so that an Issuance that is printed or logged never holds one.
	signingKey int
}

// IssuanceRequest describes what an IssuancePolicy is asked about: a Response of single sign-on, or another
// message that the identity provider signs for a service provider.
type IssuanceRequest struct {
	// HTTPRequest is the request being served.
	HTTPRequest *http.Request

	// ServiceProviderMetadata is the metadata of the service provider that the message is for.
	ServiceProviderMetadata *EntityDescriptor

	// SPSSODescriptor is the descriptor of the service provider that an assertion is issued for, and nil when no
	// assertion is.
	SPSSODescriptor *SPSSODescriptor

	// ACSEndpoint is the assertion consumer service that the Response is delivered to, whose Binding is how. It
	// is nil unless the message is a Response of single sign-on.
	ACSEndpoint *IndexedEndpoint

	// AuthnRequest is the request, for single sign-on, and nil otherwise. Its Request has no ID when the
	// identity provider initiated the exchange.
	AuthnRequest *IdpAuthnRequest

	// Session is the session of the principal that the assertion is about. It is nil when there is none: for a
	// Response that reports an error before the principal is known, and for every other message.
	Session *Session

	// Defaults is what the settings of the identity provider give: both signatures, the SignatureMethod that
	// its first signing key prefers, its AssertionLifetime, or MaxIssueDelay if that is zero, and its
	// IncludeSessionNotOnOrAfter. A policy returns it, changed as it wants.
	//
	// If the metadata of the service provider lists the signature or digest algorithms it supports, as
	// alg:SigningMethod or alg:DigestMethod, the SignatureMethod and DigestMethod of Defaults are the first of each
	// that the identity provider can sign with, in place of its own (Metadata Profile for Algorithm Support §2.5).
	// A method with SHA-1 is never chosen that way. A policy that sets either replaces what was negotiated.
	Defaults Issuance

	// signing holds the keys of the exchange. See signingExchange.
	signing *signingExchange
}

// IssuancePolicy is an interface used by IdentityProvider to decide how a Response and its Assertion are issued
// to a service provider: what is signed, with which algorithms, for how long the assertion is valid, and whether
// it is encrypted. It allows the decision to differ for each service provider. The default implementation is
// DefaultIssuancePolicy, which is used if no IssuancePolicy is specified.
type IssuancePolicy interface {
	// Issuance returns how the message of req is issued. It starts from req.Defaults, which holds the settings
	// of the identity provider. If an error is returned, or what is returned can't be done, such as a
	// SigningKeyID that no key has, nothing is sent.
	//
	// It is asked once for each part of a Response that is made, so more than once for the same response, and
	// must give the same answer each time.
	//
	// It is also asked before any other message is signed for a service provider: a Response that reports an
	// error, an ArtifactResponse, the Response to a query, a LogoutRequest or LogoutResponse, and the messages of
	// name identifier management and mapping. Only the SigningKeyID, SignatureMethod, DigestMethod and SignatureKeyName of the answer are then
	// used, as those messages are always signed, and for all but the first req only has its HTTPRequest,
	// ServiceProviderMetadata and Defaults. The metadata of the identity provider is not signed for any one
	// service provider, and is always signed with the first of IdentityProviderConfig.SigningKeys.
	//
	// It is asked as well before anything is encrypted for a service provider: an assertion, and the EncryptedID
	// of a LogoutRequest, a ManageNameIDRequest or a NameIDMappingResponse, with its NewEncryptedID. Outside single
	// sign-on only the ContentEncryptionMethod and the key transport of the answer are then used, and req has the
	// SPSSODescriptor whose key is encrypted to, and an HTTPRequest that the identity provider made itself.
	//
	// When an assertion is fetched from the AssertionStore, it is asked again, with a req that only has the
	// HTTPRequest of the requester, ServiceProviderMetadata, SPSSODescriptor and Defaults. Its AssertionEncryption
	// can then have the assertion encrypted, or refused on the URI binding, but can't have one that was sent
	// encrypted returned in plaintext.
	//
	// Whatever is returned, the Assertion is signed if the SPSSODescriptor of the service provider sets
	// WantAssertionsSigned.
	Issuance(ctx context.Context, req IssuanceRequest) (Issuance, error)
}

// ServiceProviderIssuance is how a DefaultIssuancePolicy issues to one service provider. A field that is zero
// leaves the setting of the identity provider as it is.
type ServiceProviderIssuance struct {
	// Sign is which of the Response and the Assertion are signed. See Issuance.Sign.
	Sign ResponseSigning

	// SigningKeyID is the ID of the signing key. See Issuance.SigningKeyID. Without a SignatureMethod, the one that the
	// key is used with is negotiated from the metadata of the service provider.
	SigningKeyID string

	// SignatureMethod is the identifier of the signature algorithm. See Issuance.SignatureMethod. It is used
	// whatever the metadata of the service provider lists.
	SignatureMethod string

	// DigestMethod is the identifier of the digest. See Issuance.DigestMethod. It is used whatever the metadata of
	// the service provider lists.
	DigestMethod string

	// AssertionLifetime replaces IdentityProviderConfig.AssertionLifetime.
	AssertionLifetime time.Duration

	// IncludeSessionNotOnOrAfter replaces IdentityProviderConfig.IncludeSessionNotOnOrAfter, unless it is nil.
	IncludeSessionNotOnOrAfter *bool

	// AdditionalAudiences are further audiences of the assertion. See Issuance.AdditionalAudiences.
	AdditionalAudiences []string

	// IncludeOneTimeUse gives the assertion a OneTimeUse condition. See Issuance.IncludeOneTimeUse.
	IncludeOneTimeUse bool

	// SignatureKeyName is what the KeyInfo of each signature names the key by. See SignatureKeyName.
	SignatureKeyName SignatureKeyName

	// ProxyRestriction limits the assertions that the service provider may issue on the basis of the one it is
	// given. See Issuance.ProxyRestriction.
	ProxyRestriction *ProxyRestriction

	// ContentEncryptionMethod is the identifier of the block cipher. See Issuance.ContentEncryptionMethod. It is
	// used whatever the metadata of the service provider lists.
	ContentEncryptionMethod string

	// KeyTransportMethod is the identifier of the key transport algorithm, KeyTransportDigestMethod that of its
	// digest and KeyTransportMGF that of its mask generation function. See Issuance.KeyTransportMethod. They are
	// used whatever the metadata of the service provider lists.
	KeyTransportMethod       string
	KeyTransportDigestMethod string
	KeyTransportMGF          string

	// KeyWrapMethod is the identifier of the key wrap algorithm for an elliptic curve key. See
	// Issuance.KeyWrapMethod. It is used whatever the metadata of the service provider lists.
	KeyWrapMethod string

	// AssertionEncryption replaces DefaultIssuancePolicy.AssertionEncryption, unless it is nil. It is a pointer
	// so that EncryptAssertionWhenPossible, which is the zero value, can exempt a service provider from what is
	// set for every other.
	AssertionEncryption *AssertionEncryption

	// ResponseExtensions are the protocol extensions that the Response of single sign-on carries, as
	// Issuance.ResponseExtensions describes. Nil means none.
	ResponseExtensions *ProtocolExtensions
}

// DefaultIssuancePolicy is the default IssuancePolicy. With no options set it issues to every service provider
// with the settings of the identity provider, and signs both the Response and the Assertion.
type DefaultIssuancePolicy struct {
	// AssertionEncryption is whether an assertion is encrypted as a whole: RequireAssertionEncryption issues none
	// to a service provider with no encryption key, and NoAssertionEncryption sends every assertion unencrypted.
	// See Issuance.AssertionEncryption. It is for every service provider, unless its entry in ServiceProviders
	// says otherwise.
	AssertionEncryption AssertionEncryption

	// ServiceProviders holds what differs for a service provider, by its entity ID. One that has no entry here, and is
	// registered as an IssuanceServiceProvider, is issued to with the settings that it returns.
	ServiceProviders map[string]ServiceProviderIssuance
}

// Issuance implements IssuancePolicy.
func (p DefaultIssuancePolicy) Issuance(_ context.Context, req IssuanceRequest) (Issuance, error) {
	issuance := req.Defaults
	issuance.AssertionEncryption = p.AssertionEncryption

	if req.ServiceProviderMetadata == nil {
		return issuance, nil
	}

	override, ok := p.ServiceProviders[req.ServiceProviderMetadata.EntityID]
	if !ok {
		registered, ok := req.ServiceProviderMetadata.Registration().(IssuanceServiceProvider)
		if !ok {
			return issuance, nil
		}

		override = registered.GetIssuance()
	}

	issuance.Sign = override.Sign
	issuance.AdditionalAudiences = override.AdditionalAudiences
	issuance.IncludeOneTimeUse = override.IncludeOneTimeUse
	issuance.SignatureKeyName = override.SignatureKeyName
	issuance.ProxyRestriction = override.ProxyRestriction
	issuance.ResponseExtensions = override.ResponseExtensions

	if override.SigningKeyID != "" {
		// The method of the defaults may be for another key, so it is negotiated again for this one.
		issuance.SigningKeyID, issuance.SignatureMethod = override.SigningKeyID, ""
	}

	if override.SignatureMethod != "" {
		issuance.SignatureMethod = override.SignatureMethod
	}

	if override.DigestMethod != "" {
		issuance.DigestMethod = override.DigestMethod
	}

	if override.AssertionLifetime != 0 {
		issuance.AssertionLifetime = override.AssertionLifetime
	}

	if override.IncludeSessionNotOnOrAfter != nil {
		issuance.IncludeSessionNotOnOrAfter = *override.IncludeSessionNotOnOrAfter
	}

	if override.ContentEncryptionMethod != "" {
		issuance.ContentEncryptionMethod = override.ContentEncryptionMethod
	}

	// The key transport is chosen as a whole, as its digest and mask generation function mean nothing without it.
	if override.KeyTransportMethod != "" || override.KeyTransportDigestMethod != "" || override.KeyTransportMGF != "" {
		issuance.KeyTransportMethod = override.KeyTransportMethod
		issuance.KeyTransportDigestMethod = override.KeyTransportDigestMethod
		issuance.KeyTransportMGF = override.KeyTransportMGF
	}

	if override.KeyWrapMethod != "" {
		issuance.KeyWrapMethod = override.KeyWrapMethod
	}

	if override.AssertionEncryption != nil {
		issuance.AssertionEncryption = *override.AssertionEncryption
	}

	return issuance, nil
}

// issuanceDigestMethods are the identifiers that Issuance.DigestMethod may have.
var issuanceDigestMethods = []string{
	"http://www.w3.org/2000/09/xmldsig#sha1",
	"http://www.w3.org/2001/04/xmlenc#sha256",
	"http://www.w3.org/2001/04/xmldsig-more#sha384",
	"http://www.w3.org/2001/04/xmlenc#sha512",
}

// resolveAssertionLifetime returns the lifetime that an Issuance gives, or the default if it gives none, and an error
// if it is negative or too short to be written (see checkValidityPrecision).
func resolveAssertionLifetime(lifetime, defaultLifetime time.Duration, skew clockSkew) (time.Duration, error) {
	if lifetime < 0 {
		return 0, errors.New("AssertionLifetime must not be negative")
	}

	if lifetime == 0 {
		lifetime = defaultLifetime
	}

	return lifetime, checkValidityPrecision(lifetime, skew)
}

// checkValidityPrecision returns an error if an assertion with this lifetime would be valid for less than the
// millisecond its times are written to (see RelaxedTime): from MaxClockSkew before it is made to lifetime after.
// NotBefore and NotOnOrAfter could then be written as the same instant, and no instant would be valid. A window of a
// millisecond or more is always written with NotBefore before NotOnOrAfter, as rounding to the millisecond keeps two
// times a millisecond apart.
func checkValidityPrecision(lifetime time.Duration, skew clockSkew) error {
	if time.Duration(skew)+lifetime < time.Millisecond {
		return fmt.Errorf("AssertionLifetime %s with MaxClockSkew %s is shorter than the millisecond that the validity of an assertion is written to", lifetime, time.Duration(skew))
	}

	return nil
}

// defaultIssuance returns the Issuance that the settings of the identity provider give.
func (idp *IdentityProvider) defaultIssuance(ctx context.Context) (Issuance, error) {
	defaults := Issuance{
		Sign:                       SignResponseAndAssertion,
		SignatureMethod:            dsig.RSASHA256SignatureMethod,
		AssertionLifetime:          idp.Config.GetAssertionLifetime(ctx),
		IncludeSessionNotOnOrAfter: idp.Config.GetIncludeSessionNotOnOrAfter(ctx),
	}

	if defaults.AssertionLifetime < 0 {
		return defaults, errors.New("AssertionLifetime must not be negative")
	}

	if defaults.AssertionLifetime == 0 {
		defaults.AssertionLifetime = idp.maxIssueDelay(ctx)
	}

	if err := checkValidityPrecision(defaults.AssertionLifetime, idp.clockSkew(ctx)); err != nil {
		return defaults, err
	}

	return defaults, nil
}

// issuance asks the IssuancePolicy of the identity provider how the message of req is issued, with the Defaults
// of req filled in, and returns the answer once it is known to be one that can be carried out. Nothing else asks
// the policy, so every message is issued by an answer that passed here.
func (idp *IdentityProvider) issuance(req IssuanceRequest) (Issuance, error) {
	issuance, notes, err := idp.resolveIssuance(req)
	if err != nil {
		return Issuance{}, err
	}

	// A message that answers no AuthnRequest is one that the identity provider chose to send to the service
	// provider of the metadata.
	state := requestState{verified: true}
	if req.AuthnRequest != nil {
		state = req.AuthnRequest.state()
	}

	if req.ServiceProviderMetadata != nil {
		state.serviceProvider = req.ServiceProviderMetadata.EntityID
	}

	idp.observeAlgorithmFallback(req.HTTPRequest, state, req.ServiceProviderMetadata, notes)

	return issuance, nil
}

// resolveIssuance is issuance, which logs what this returns as notes: why an algorithm that is used was not
// negotiated with the service provider although its metadata lists algorithms. See negotiateAlgorithms.
func (idp *IdentityProvider) resolveIssuance(req IssuanceRequest) (Issuance, []negotiationNote, error) {
	defaults, err := idp.defaultIssuance(requestContext(req.HTTPRequest))
	if err != nil {
		return Issuance{}, nil, err
	}

	// Keys that are not valid only matter when something is signed, which then fails with keysErr.
	keys, keysErr := exchangeOf(&req.signing).signingKeys(requestContext(req.HTTPRequest), idp)
	if keysErr == nil {
		defaults.SignatureMethod = keys[0].methods()[0]
	}

	own := defaults

	defaults, notes := idp.negotiateAlgorithms(req, defaults, keys)

	req.Defaults = defaults

	var policy IssuancePolicy = DefaultIssuancePolicy{}
	if idp.Config.GetIssuancePolicy(requestContext(req.HTTPRequest)) != nil {
		policy = idp.Config.GetIssuancePolicy(requestContext(req.HTTPRequest))
	}

	issuance, err := policy.Issuance(requestContext(req.HTTPRequest), req)
	if err != nil {
		return Issuance{}, nil, fmt.Errorf("IssuancePolicy: %w", err)
	}

	keyChosen := issuance.SigningKeyID != ""

	issuance, note, err := selectSigningKey(req, issuance, keys, keysErr)
	if err != nil {
		return Issuance{}, nil, fmt.Errorf("IssuancePolicy: %w", err)
	}

	issuance, err = idp.completeIssuance(req, issuance)
	if err != nil {
		return Issuance{}, nil, fmt.Errorf("IssuancePolicy: %w", err)
	}

	// What the policy chose for the service provider is not a failure to negotiate.
	notes = slices.DeleteFunc(notes, func(note negotiationNote) bool {
		if note.signature {
			return keyChosen || issuance.SignatureMethod != own.SignatureMethod
		}

		return issuance.DigestMethod != own.DigestMethod
	})

	if note != "" {
		notes = append(notes, negotiationNote{signature: true, text: note})
	}

	return issuance, notes, nil
}

// completeIssuance returns issuance, which the policy gave for req, with what it left empty filled in from the
// Defaults of req and with the Assertion signed if the service provider wants that, or an error if it can't be
// carried out.
func (idp *IdentityProvider) completeIssuance(req IssuanceRequest, issuance Issuance) (Issuance, error) {
	switch issuance.Sign {
	case SignResponseAndAssertion, SignAssertion:
	case SignResponse:
		// SAML2Int SDP-MD01: the service provider says in its metadata whether its assertions are signed, and
		// that can change without the operator of the identity provider.
		if req.SPSSODescriptor != nil && req.SPSSODescriptor.WantAssertionsSigned != nil && *req.SPSSODescriptor.WantAssertionsSigned {
			issuance.Sign = SignResponseAndAssertion
		}
	default:
		return Issuance{}, fmt.Errorf("unknown ResponseSigning %d", issuance.Sign)
	}

	switch issuance.SignatureKeyName {
	case NoSignatureKeyName, SignatureKeyNameKeyID, SignatureKeyNameCertificateSubject:
	default:
		return Issuance{}, fmt.Errorf("unknown SignatureKeyName %d", issuance.SignatureKeyName)
	}

	// The digest of the Defaults is one that was negotiated with the service provider, or empty.
	if issuance.DigestMethod == "" {
		issuance.DigestMethod = req.Defaults.DigestMethod
	}

	lifetime, err := resolveAssertionLifetime(issuance.AssertionLifetime, req.Defaults.AssertionLifetime, idp.clockSkew(requestContext(req.HTTPRequest)))
	if err != nil {
		return Issuance{}, err
	}

	issuance.AssertionLifetime = lifetime

	if issuance.DigestMethod != "" && !slices.Contains(issuanceDigestMethods, issuance.DigestMethod) {
		return Issuance{}, fmt.Errorf("unsupported digest method %q", issuance.DigestMethod)
	}

	if err := idp.checkIssuanceEncryption(requestContext(req.HTTPRequest), issuance); err != nil {
		return Issuance{}, err
	}

	return completeIssuanceConditions(req.ServiceProviderMetadata, issuance)
}

// checkIssuanceEncryption returns an error if issuance chooses an encryption algorithm that the identity provider
// can't or may not encrypt with, or an AssertionEncryption that is none of the constants. It is checked for every
// message, and not when something is encrypted, so that a choice that can't be carried out is found before the
// service provider it is for is sent an assertion in plaintext, or one encrypted with something else. An issuance that chooses none is not checked: the algorithms
// of the identity provider are then looked at when they are negotiated with.
func (idp *IdentityProvider) checkIssuanceEncryption(ctx context.Context, issuance Issuance) error {
	switch issuance.AssertionEncryption {
	case EncryptAssertionWhenPossible, RequireAssertionEncryption, NoAssertionEncryption:
	default:
		return fmt.Errorf("unknown AssertionEncryption %d", issuance.AssertionEncryption)
	}

	if !issuance.choosesEncryption() {
		return nil
	}

	policy, err := idp.encryptionPolicy(ctx)
	if err != nil {
		return err
	}

	_, err = policy.encrypterFor(nil, issuance, nil)

	return err
}

// choosesEncryption returns whether the issuance names an encryption algorithm or a parameter of one.
func (issuance Issuance) choosesEncryption() bool {
	return issuance.ContentEncryptionMethod != "" || issuance.KeyTransportMethod != "" ||
		issuance.KeyTransportDigestMethod != "" || issuance.KeyTransportMGF != "" || issuance.KeyWrapMethod != ""
}

// completeIssuanceConditions returns issuance with the AdditionalAudiences that the assertion states for the
// service provider with that metadata, or an error if they or its ProxyRestriction can't be stated.
func completeIssuanceConditions(metadata *EntityDescriptor, issuance Issuance) (Issuance, error) {
	audiences, err := additionalAudiences(metadata, issuance.AdditionalAudiences)
	if err != nil {
		return Issuance{}, err
	}

	issuance.AdditionalAudiences = audiences

	if err := checkProxyRestriction(issuance.ProxyRestriction); err != nil {
		return Issuance{}, err
	}

	return issuance, nil
}

// checkProxyRestriction returns an error if restriction, which may be nil, is not one that an assertion can
// state.
func checkProxyRestriction(restriction *ProxyRestriction) error {
	if restriction == nil {
		return nil
	}

	if restriction.Count != nil && *restriction.Count < 0 {
		return errors.New("ProxyRestriction Count must not be negative")
	}

	for _, audience := range restriction.Audiences {
		if audience.Value == "" {
			return errors.New("a ProxyRestriction Audience is empty")
		}
	}

	return nil
}

// additionalAudiences returns audiences without those that are repeated or are the entity ID of the service
// provider, which an assertion names anyway, or an error if one is empty.
func additionalAudiences(metadata *EntityDescriptor, audiences []string) ([]string, error) {
	var additional []string

	for _, audience := range audiences {
		if audience == "" {
			return nil, errors.New("an additional audience is empty")
		}

		if slices.Contains(additional, audience) || (metadata != nil && audience == metadata.EntityID) {
			continue
		}

		additional = append(additional, audience)
	}

	return additional, nil
}

// Issuance returns how the Response to this request and its Assertion are issued, as the IssuancePolicy of the
// identity provider decides for a principal with that session, which is nil if there is none. What it returns is
// complete: the SignatureMethod and the AssertionLifetime are never empty, SigningKeyID is the ID of the key that is
// signed with, if it has one, and Sign allows for the
// WantAssertionsSigned of the service provider. An AssertionMaker other than DefaultAssertionMaker uses it for
// the AssertionLifetime, IncludeSessionNotOnOrAfter, AdditionalAudiences and ProxyRestriction of the assertion that
// it makes;
// MakeAssertionEl and MakeResponse apply the rest, with Session as the session.
func (req *IdpAuthnRequest) Issuance(session *Session) (Issuance, error) {
	if req.ServiceProviderMetadata == nil {
		return Issuance{}, errors.New("the request has no service provider")
	}

	issuanceRequest := IssuanceRequest{
		HTTPRequest:             req.HTTPRequest,
		ServiceProviderMetadata: req.ServiceProviderMetadata,
		SPSSODescriptor:         req.SPSSODescriptor,
		Session:                 session,
		signing:                 exchangeOf(&req.signing),
	}

	// An assertion that answers a query is issued with a request that has no endpoint and no AuthnRequest.
	if req.ACSEndpoint != nil {
		issuanceRequest.ACSEndpoint, issuanceRequest.AuthnRequest = req.ACSEndpoint, req
	}

	issuance, notes, err := req.IDP.resolveIssuance(issuanceRequest)
	if err != nil {
		return Issuance{}, err
	}

	// Only the Response of single sign-on, which reports success or an error, carries the extensions, so a query
	// is not refused for extensions it doesn't send.
	if issuanceRequest.ACSEndpoint != nil {
		if err = issuance.ResponseExtensions.check(); err != nil {
			return Issuance{}, fmt.Errorf("IssuancePolicy: ResponseExtensions: %w", err)
		}
	}

	// The policy is asked for each part of a response, and what was not negotiated is reported for the first.
	if len(notes) != 0 && !req.algorithmFallbackLogged {
		req.algorithmFallbackLogged = true

		req.IDP.observeAlgorithmFallback(req.HTTPRequest, req.state(), req.ServiceProviderMetadata, notes)
	}

	return issuance, nil
}

// oneTimeUse returns the OneTimeUse condition that issuance gives the assertion, or nil.
func oneTimeUse(issuance Issuance) *OneTimeUse {
	if !issuance.IncludeOneTimeUse {
		return nil
	}

	return &OneTimeUse{}
}
