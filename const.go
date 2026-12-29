// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto/rand"
	"regexp"
	"time"

	"authelia.com/provider/saml/internal/rsakey"
)

const (
	day   = 24 * time.Hour
	month = 30 * day  // Assumed to be 30 days.
	year  = 365 * day // Assumed to be non-leap year.
)

// ASVS v5.0.0-1.3.12: regular expressions must not backtrack exponentially. These run on untrusted durations, and
// package regexp takes time linear in its input.
var (
	durationRegexp     = regexp.MustCompile(`^(-?)P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)D)?(?:T(.+))?$`)
	durationTimeRegexp = regexp.MustCompile(`^(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)(?:\.(\d+))?S)?$`)
)

// RedirectQueryFormField is the POST form field which re-presents a signed HTTP-Redirect request. See
// samlidp.AuthnRequest.RedirectQuery.
const RedirectQueryFormField = "SAMLRedirectQuery"

// DefaultMinimumRSAKeySize is the shortest RSA key, in bits, that samlidp.DefaultEncryptionKeyEnforcer
// accepts unless its MinimumRSAKeySize is set. It follows NIST SP 800-131A, which disallows RSA keys
// shorter than 2048 bits for key transport.
//
// DEFAULT MISS ASVS v5.0.0-11.2.3: every primitive must have at least 128 bits of security, which takes an RSA key of
// 3072 bits, and one of 2048 bits has 112. Set MinimumRSAKeySize of the enforcer to 3072.
const DefaultMinimumRSAKeySize = 2048

// MaximumRSAKeySize is the longest RSA key that is used, in bits, whether it is public or private, the key of this
// entity or of another, and in a certificate or a ds:KeyValue. Nothing is signed, verified, encrypted or decrypted with
// a longer one, and no option allows it. The cost of an operation with an RSA key grows with the square of its size,
// crypto/rsa has no limit of its own, and metadata can hold a key of millions of bits, with which a single operation
// takes seconds or more.
//
// ASVS v5.0.0-15.2.2: functionality that is resource-demanding must be defended against a loss of availability, which
// is that of an RSA operation with a huge key that another party chose.
const MaximumRSAKeySize = rsakey.MaximumSize

// DefaultMinimumECKeySize is the size in bits of the smallest curve of an elliptic curve key that
// samlidp.DefaultEncryptionKeyEnforcer accepts unless its MinimumECKeySize is set. It is that of P-256, the smallest
// curve that the SAML V2.0 Deployment Profile for Federation Interoperability allows (SDP-MD07).
//
// ASVS v5.0.0-11.2.3: every primitive must have at least 128 bits of security, which an elliptic curve key of 256 bits
// has.
const DefaultMinimumECKeySize = 256

// artifactTypeCode is the type code of the one artifact format of SAML V2.0 (SAMLBind §3.6.4.2). No other
// format may be used with the binding (errata E4).
const artifactTypeCode = 0x0004

// artifactSize is the size of an artifact of that type before it is encoded: the type code, the endpoint
// index, the SourceID and the MessageHandle.
const artifactSize = 2 + 2 + 20 + 20

// DefaultArtifactLifetime is how long an artifact can be resolved for when samlidp.Config.ArtifactLifetime is not set.
// SAMLCore §3.5.3 asks for the shortest practical time: the service provider resolves the artifact while it handles the
// request that delivers it.
const DefaultArtifactLifetime = time.Minute

// DefaultMemoryArtifactStoreCapacity is the capacity of the samlidp.MemoryArtifactStore a samlidp.Provider uses when it
// has no ArtifactStore.
const DefaultMemoryArtifactStoreCapacity = 4096

// DefaultMemoryArtifactStorePrincipalLimit is the PrincipalLimit of a samlidp.MemoryArtifactStore that doesn't set one.
// A service provider resolves an artifact as soon as it is delivered, so no user has nearly as many waiting.
const DefaultMemoryArtifactStorePrincipalLimit = 64

// The names of the attributes that the attribute bundles of the REFEDS entity categories hold, each with the NameFormat
// urn:oasis:names:tc:SAML:2.0:attrname-format:uri. samlidp.DefaultAssertionMaker states those of the fields of a
// Session under these names, as attributes of the X.500/LDAP Attribute Profile which state x500:Encoding="LDAP" (X.500
// profile §2.4). A session has no field for EduPersonTargetedIDAttributeName, EduPersonAssuranceAttributeName and
// SchacHomeOrganizationAttributeName, which are stated when Session.CustomAttributes holds an attribute with the name.
const (
	// DisplayNameAttributeName names displayName, which is Session.UserDisplayName.
	DisplayNameAttributeName = "urn:oid:2.16.840.1.113730.3.1.241"

	// GivenNameAttributeName names givenName, which is Session.UserGivenName.
	GivenNameAttributeName = "urn:oid:2.5.4.42"

	// SurnameAttributeName names sn, which is Session.UserSurname.
	SurnameAttributeName = "urn:oid:2.5.4.4"

	// MailAttributeName names mail, which is Session.UserEmail.
	MailAttributeName = "urn:oid:0.9.2342.19200300.100.1.3"

	// EduPersonPrincipalNameAttributeName names eduPersonPrincipalName, which is Session.EduPersonPrincipalName,
	// or else Session.UserEmail.
	EduPersonPrincipalNameAttributeName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.6"

	// EduPersonTargetedIDAttributeName names eduPersonTargetedID, whose value is a persistent NameID.
	EduPersonTargetedIDAttributeName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.10"

	// EduPersonScopedAffiliationAttributeName names eduPersonScopedAffiliation, which is
	// Session.UserScopedAffiliation.
	EduPersonScopedAffiliationAttributeName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.9"

	// EduPersonAssuranceAttributeName names eduPersonAssurance, whose values are those of the REFEDS Assurance
	// Framework.
	EduPersonAssuranceAttributeName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.11"

	// SchacHomeOrganizationAttributeName names schacHomeOrganization, the domain name of the organization of the
	// principal.
	SchacHomeOrganizationAttributeName = "urn:oid:1.3.6.1.4.1.25178.1.2.9"
)

// DefaultMemoryReplayStoreCapacity is the capacity of the MemoryReplayStore that a samlidp.Provider or a
// samlsp.Provider uses when it has no ReplayStore. Each key takes roughly 250 bytes, so a full store takes roughly 16
// MB.
const DefaultMemoryReplayStoreCapacity = 65536

// DefaultMemoryReplayStorePrincipalLimit is the PrincipalLimit of a MemoryReplayStore that doesn't set one. A key of an
// AuthnRequest is held for up to ten and a half minutes with the default MaxIssueDelay and MaxClockSkew, in which no
// user logs in to nearly as many service providers, and it takes hundreds of users to fill a store of the default
// capacity.
//
// ASVS v5.0.0-15.2.2: use of a limited resource must be bounded for each user, so that none of them can fill the store
// and have the messages of the others refused.
const DefaultMemoryReplayStorePrincipalLimit = 256

const (
	// replayPrincipalPrefix is the prefix of what a MemoryReplayStore counts the keys of a principal by.
	replayPrincipalPrefix = "principal"

	// replayServiceProviderPrefix is the prefix of what a MemoryReplayStore counts the keys of a service provider by.
	replayServiceProviderPrefix = "serviceprovider"
)

// SubjectIDAttributeName and PairwiseIDAttributeName are the names of the attributes of the SAML V2.0 Subject
// Identifier Attributes Profile, whose NameFormat is urn:oasis:names:tc:SAML:2.0:attrname-format:uri. Both have
// one value, of the form uniqueID@scope, which is compared without regard to case. A subject-id is the same for
// every service provider, and a pairwise-id is an opaque one that differs for each.
const (
	SubjectIDAttributeName  = "urn:oasis:names:tc:SAML:attribute:subject-id"
	PairwiseIDAttributeName = "urn:oasis:names:tc:SAML:attribute:pairwise-id"
)

// HTTPPostBinding is the official URN for the HTTP-POST binding (transport).
const HTTPPostBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"

// HTTPRedirectBinding is the official URN for the HTTP-Redirect binding (transport).
const HTTPRedirectBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"

// HTTPPostSimpleSignBinding is the URN for the HTTP-POST-SimpleSign binding, which is that of HTTP-POST with a
// signature over the octets of the message, in place of one in its XML or in addition to it.
const HTTPPostSimpleSignBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST-SimpleSign"

// HTTPArtifactBinding is the official URN for the HTTP-Artifact binding (transport).
const HTTPArtifactBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"

// SOAPBinding is the official URN for the SOAP binding (transport).
const SOAPBinding = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP"

// URIBinding is the official URN for the SAML URI binding, by which an assertion is fetched by its ID.
const URIBinding = "urn:oasis:names:tc:SAML:2.0:bindings:URI"

// PAOSBinding is the official URN for the reverse SOAP (PAOS) binding, which a service provider receives the Response
// of the Enhanced Client or Proxy profile on.
const PAOSBinding = "urn:oasis:names:tc:SAML:2.0:bindings:PAOS"

// SOAPBindingV1 is the URN for the SOAP binding in SAML 1.0.
const SOAPBindingV1 = "urn:oasis:names:tc:SAML:1.0:bindings:SOAP-binding"

// Metadata as been renamed to EntityDescriptor
//
// This change was made to be consistent with the rest of the API which uses names
// from the SAML specification for types.
//
// This is a tombstone to help you discover this fact. You should update references
// to saml.Metadata to be saml.EntityDescriptor.
var Metadata = struct{}{}

// The names of the entity attributes that federations use, each with the NameFormat
// urn:oasis:names:tc:SAML:2.0:attrname-format:uri.
const (
	// EntityCategoryAttributeName names the categories that an entity belongs to, which its registrar vouches for.
	EntityCategoryAttributeName = "http://macedir.org/entity-category"

	// EntityCategorySupportAttributeName names the categories that an entity supports: an identity provider
	// lists a category here when it releases the attributes of the category to the service providers in it.
	EntityCategorySupportAttributeName = "http://macedir.org/entity-category-support"

	// AssuranceCertificationAttributeName names the certifications that an entity has, such as
	// AssuranceCertificationSIRTFI (SAML V2.0 Identity Assurance Profiles §3).
	AssuranceCertificationAttributeName = "urn:oasis:names:tc:SAML:attribute:assurance-certification"

	// SubjectIDRequirementAttributeName names the subject identifier that a service provider requires. See
	// EntityDescriptor.SubjectIDRequirement.
	SubjectIDRequirementAttributeName = "urn:oasis:names:tc:SAML:profiles:subject-id:req"
)

// Values of the entity attributes that federations use.
const (
	// EntityCategoryResearchAndScholarship is the REFEDS Research and Scholarship category.
	EntityCategoryResearchAndScholarship = "http://refeds.org/category/research-and-scholarship"

	// EntityCategoryCodeOfConductV1 is the GÉANT Data Protection Code of Conduct, version 1.
	EntityCategoryCodeOfConductV1 = "http://www.geant.net/uri/dataprotection-code-of-conduct/v1"

	// EntityCategoryCodeOfConductV2 is the REFEDS Data Protection Code of Conduct, version 2.
	EntityCategoryCodeOfConductV2 = "https://refeds.org/category/code-of-conduct/v2"

	// EntityCategoryAnonymous, EntityCategoryPseudonymous and EntityCategoryPersonalized are the REFEDS access
	// categories.
	EntityCategoryAnonymous    = "https://refeds.org/category/anonymous"
	EntityCategoryPseudonymous = "https://refeds.org/category/pseudonymous"
	EntityCategoryPersonalized = "https://refeds.org/category/personalized"

	// AssuranceCertificationSIRTFI is the REFEDS Security Incident Response Trust Framework for Federated
	// Identity, a value of AssuranceCertificationAttributeName.
	AssuranceCertificationSIRTFI = "https://refeds.org/sirtfi"
)

// The namespaces of the metadata extensions that are modelled, and the prefixes they are marshalled with, which are
// those their specifications use.
const (
	mduiNamespace   = "urn:oasis:names:tc:SAML:metadata:ui"
	mdattrNamespace = "urn:oasis:names:tc:SAML:metadata:attribute"
	mdrpiNamespace  = "urn:oasis:names:tc:SAML:metadata:rpi"
	shibmdNamespace = "urn:mace:shibboleth:metadata:1.0"

	refedsNamespace = "http://refeds.org/metadata"
	algNamespace    = "urn:oasis:names:tc:SAML:metadata:algsupport"
)

// REFEDSSecurityContactType is the ContactPerson.REFEDSContactType of the security contact that the REFEDS Security
// Contact Metadata Extension defines, and Sirtfi requires. Its ContactType is other.
const REFEDSSecurityContactType = "http://refeds.org/metadata/contactType/security"

// MaxRelayStateLength is the length in bytes that a RelayState must not exceed (SAMLBind §3.4.3, §3.5.3, §3.6.3.1).
//
// ASVS v5.0.0-4.2.5: what is sent must not make a URI that is too long for its receiver to accept. This is the limit
// unless AllowLongRelayState is set.
const MaxRelayStateLength = 80

// The values of RequestedAuthnContext.Comparison, from SAMLCore §3.3.2.2.1. An empty Comparison
// means AuthnContextComparisonExact.
const (
	AuthnContextComparisonExact   = "exact"
	AuthnContextComparisonMinimum = "minimum"
	AuthnContextComparisonMaximum = "maximum"
	AuthnContextComparisonBetter  = "better"
)

// StatusSuccess means the request succeeded. Additional information MAY be returned in the <StatusMessage> and/or
// <StatusDetail> elements.
//
// TODO(ross): this value is mostly constant, but is mutated in tests. Fix the hacky test so this can be const.
var StatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"

const (
	// The permissible top-level <StatusCode> values are as follows:.

	// StatusRequester means the request could not be performed due to an error on the part of the requester.
	StatusRequester = "urn:oasis:names:tc:SAML:2.0:status:Requester"

	// StatusResponder means the request could not be performed due to an error on the part of the SAML responder or
	// SAML authority.
	StatusResponder = "urn:oasis:names:tc:SAML:2.0:status:Responder"

	// StatusVersionMismatch means the SAML responder could not process the request because the version of the request
	// message was incorrect.
	StatusVersionMismatch = "urn:oasis:names:tc:SAML:2.0:status:VersionMismatch"

	// The following second-level status codes are referenced at various places in this specification. Additional
	// second-level status codes MAY be defined in future versions of the SAML specification. System entities
	// are free to define more specific status codes by defining appropriate URI references.

	// StatusAuthnFailed means the responding provider was unable to successfully authenticate the principal.
	StatusAuthnFailed = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"

	// StatusInvalidAttrNameOrValue means Unexpected or invalid content was encountered within a <saml:Attribute> or
	// <saml:AttributeValue> element.
	StatusInvalidAttrNameOrValue = "urn:oasis:names:tc:SAML:2.0:status:InvalidAttrNameOrValue"

	// StatusInvalidNameIDPolicy means the responding provider cannot or will not support the requested name identifier
	// policy.
	StatusInvalidNameIDPolicy = "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy"

	// StatusNoAuthnContext means the specified authentication context requirements cannot be met by the responder.
	StatusNoAuthnContext = "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext"

	// StatusNoAvailableIDP is used by an intermediary to indicate that none of the supported identity provider <Loc>
	// elements in an <IDPList> can be resolved or that none of the supported identity providers are available.
	StatusNoAvailableIDP = "urn:oasis:names:tc:SAML:2.0:status:NoAvailableIDP"

	// StatusNoPassive means Indicates the responding provider cannot authenticate the principal passively, as has been
	// requested.
	StatusNoPassive = "urn:oasis:names:tc:SAML:2.0:status:NoPassive" //nolint:gosec

	// StatusNoSupportedIDP is used by an intermediary to indicate that none of the identity providers in an <IDPList>
	// are supported by the intermediary.
	StatusNoSupportedIDP = "urn:oasis:names:tc:SAML:2.0:status:NoSupportedIDP"

	// StatusPartialLogout is used by a session authority to indicate to a session participant that it was not able to
	// propagate logout to all other session participants.
	StatusPartialLogout = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout"

	// StatusProxyCountExceeded means Indicates that a responding provider cannot authenticate the principal directly
	// and is not permitted to proxy the request further.
	StatusProxyCountExceeded = "urn:oasis:names:tc:SAML:2.0:status:ProxyCountExceeded"

	// StatusRequestDenied means the SAML responder or SAML authority is able to process the request but has chosen not
	// to respond. This status code MAY be used when there is concern about the security context of the request message
	// or the sequence of request messages received from a particular requester.
	StatusRequestDenied = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied"

	// StatusRequestUnsupported means the SAML responder or SAML authority does not support the request.
	StatusRequestUnsupported = "urn:oasis:names:tc:SAML:2.0:status:RequestUnsupported"

	// StatusRequestVersionDeprecated means the SAML responder cannot process any requests with the protocol version
	// specified in the request.
	StatusRequestVersionDeprecated = "urn:oasis:names:tc:SAML:2.0:status:RequestVersionDeprecated"

	// StatusRequestVersionTooHigh means the SAML responder cannot process the request because the protocol version
	// specified in the request message is a major upgrade from the highest protocol version supported by the responder.
	StatusRequestVersionTooHigh = "urn:oasis:names:tc:SAML:2.0:status:RequestVersionTooHigh"

	// StatusRequestVersionTooLow means the SAML responder cannot process the request because the protocol version
	// specified in the request message is too low.
	StatusRequestVersionTooLow = "urn:oasis:names:tc:SAML:2.0:status:RequestVersionTooLow"

	// StatusResourceNotRecognized means the resource value provided in the request message is invalid or unrecognized.
	StatusResourceNotRecognized = "urn:oasis:names:tc:SAML:2.0:status:ResourceNotRecognized"

	// StatusTooManyResponses means the response message would contain more elements than the SAML responder is able to
	// return.
	StatusTooManyResponses = "urn:oasis:names:tc:SAML:2.0:status:TooManyResponses"

	// StatusUnknownAttrProfile means an entity that has no knowledge of a particular attribute profile has been
	// presented with an attribute means drawn from that profile.
	StatusUnknownAttrProfile = "urn:oasis:names:tc:SAML:2.0:status:UnknownAttrProfile"

	// StatusUnknownPrincipal means the responding provider does not recognize the principal specified or implied by the
	// request.
	StatusUnknownPrincipal = "urn:oasis:names:tc:SAML:2.0:status:UnknownPrincipal"

	// StatusUnsupportedBinding means the SAML responder cannot properly fulfill the request using the protocol binding
	// specified in the request.
	StatusUnsupportedBinding = "urn:oasis:names:tc:SAML:2.0:status:UnsupportedBinding"
)

// The attribute name formats of SAMLCore §8.2: unspecified (§8.2.1), uri (§8.2.2) and basic (§8.2.3).
const (
	AttributeNameFormatUnspecified = "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"
	AttributeNameFormatURI         = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
	AttributeNameFormatBasic       = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
)

// X500AttributeNamespace is the namespace of the XML attributes of the SAML V2.0 X.500/LDAP Attribute Profile, which
// is the one of its x500:Encoding attribute (X.500 profile §2.4).
const X500AttributeNamespace = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500"

// X500EncodingLDAP is the value of x500:Encoding which states that the values of an attribute are encoded as LDAP
// does (X.500 profile §2.4).
const X500EncodingLDAP = "LDAP"

// The authentication context classes of SAMLAuthnCxt §3.4, for Session.AuthnContextClassRef,
// RequestedAuthnContext.AuthnContextClassRefs and DefaultAuthnContextEnforcer.Strength. The specification gives
// them no order of strength.
//
//nolint:gosec // G101: these are URIs of authentication context classes, not credentials.
const (
	// AuthnContextClassInternetProtocol is the authentication context class of SAMLAuthnCxt §3.4.1.
	AuthnContextClassInternetProtocol = "urn:oasis:names:tc:SAML:2.0:ac:classes:InternetProtocol"

	// AuthnContextClassInternetProtocolPassword is the authentication context class of SAMLAuthnCxt §3.4.2.
	AuthnContextClassInternetProtocolPassword = "urn:oasis:names:tc:SAML:2.0:ac:classes:InternetProtocolPassword"

	// AuthnContextClassKerberos is the authentication context class of SAMLAuthnCxt §3.4.3.
	AuthnContextClassKerberos = "urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos"

	// AuthnContextClassMobileOneFactorUnregistered is the authentication context class of SAMLAuthnCxt §3.4.4.
	AuthnContextClassMobileOneFactorUnregistered = "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileOneFactorUnregistered"

	// AuthnContextClassMobileTwoFactorUnregistered is the authentication context class of SAMLAuthnCxt §3.4.5.
	AuthnContextClassMobileTwoFactorUnregistered = "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered"

	// AuthnContextClassMobileOneFactorContract is the authentication context class of SAMLAuthnCxt §3.4.6.
	AuthnContextClassMobileOneFactorContract = "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileOneFactorContract"

	// AuthnContextClassMobileTwoFactorContract is the authentication context class of SAMLAuthnCxt §3.4.7.
	AuthnContextClassMobileTwoFactorContract = "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract"

	// AuthnContextClassPassword is the authentication context class of SAMLAuthnCxt §3.4.8.
	AuthnContextClassPassword = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"

	// AuthnContextClassPasswordProtectedTransport is the authentication context class of SAMLAuthnCxt §3.4.9.
	AuthnContextClassPasswordProtectedTransport = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

	// AuthnContextClassPreviousSession is the authentication context class of SAMLAuthnCxt §3.4.10.
	AuthnContextClassPreviousSession = "urn:oasis:names:tc:SAML:2.0:ac:classes:PreviousSession"

	// AuthnContextClassX509 is the authentication context class of SAMLAuthnCxt §3.4.11.
	AuthnContextClassX509 = "urn:oasis:names:tc:SAML:2.0:ac:classes:X509"

	// AuthnContextClassPGP is the authentication context class of SAMLAuthnCxt §3.4.12.
	AuthnContextClassPGP = "urn:oasis:names:tc:SAML:2.0:ac:classes:PGP"

	// AuthnContextClassSPKI is the authentication context class of SAMLAuthnCxt §3.4.13.
	AuthnContextClassSPKI = "urn:oasis:names:tc:SAML:2.0:ac:classes:SPKI"

	// AuthnContextClassXMLDSig is the authentication context class of SAMLAuthnCxt §3.4.14.
	AuthnContextClassXMLDSig = "urn:oasis:names:tc:SAML:2.0:ac:classes:XMLDSig"

	// AuthnContextClassSmartcard is the authentication context class of SAMLAuthnCxt §3.4.15.
	AuthnContextClassSmartcard = "urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard"

	// AuthnContextClassSmartcardPKI is the authentication context class of SAMLAuthnCxt §3.4.16.
	AuthnContextClassSmartcardPKI = "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI"

	// AuthnContextClassSoftwarePKI is the authentication context class of SAMLAuthnCxt §3.4.17.
	AuthnContextClassSoftwarePKI = "urn:oasis:names:tc:SAML:2.0:ac:classes:SoftwarePKI"

	// AuthnContextClassTelephony is the authentication context class of SAMLAuthnCxt §3.4.18.
	AuthnContextClassTelephony = "urn:oasis:names:tc:SAML:2.0:ac:classes:Telephony"

	// AuthnContextClassNomadTelephony is the authentication context class of SAMLAuthnCxt §3.4.19.
	AuthnContextClassNomadTelephony = "urn:oasis:names:tc:SAML:2.0:ac:classes:NomadTelephony"

	// AuthnContextClassPersonalTelephony is the authentication context class of SAMLAuthnCxt §3.4.20. The schema
	// listing of that section spells the class PersonalizedTelephony.
	AuthnContextClassPersonalTelephony = "urn:oasis:names:tc:SAML:2.0:ac:classes:PersonalTelephony"

	// AuthnContextClassAuthenticatedTelephony is the authentication context class of SAMLAuthnCxt §3.4.21.
	AuthnContextClassAuthenticatedTelephony = "urn:oasis:names:tc:SAML:2.0:ac:classes:AuthenticatedTelephony"

	// AuthnContextClassSecureRemotePassword is the authentication context class of SAMLAuthnCxt §3.4.22.
	AuthnContextClassSecureRemotePassword = "urn:oasis:names:tc:SAML:2.0:ac:classes:SecureRemotePassword"

	// AuthnContextClassTLSClient is the authentication context class of SAMLAuthnCxt §3.4.23.
	AuthnContextClassTLSClient = "urn:oasis:names:tc:SAML:2.0:ac:classes:TLSClient"

	// AuthnContextClassTimeSyncToken is the authentication context class of SAMLAuthnCxt §3.4.24.
	AuthnContextClassTimeSyncToken = "urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken"

	// AuthnContextClassUnspecified is the authentication context class of SAMLAuthnCxt §3.4.25.
	AuthnContextClassUnspecified = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"
)

// attributeExtPrefix is the prefix that the XML attributes of the SAML V2.0 Attribute Extensions are marshalled with,
// which is the one their specification uses.
const attributeExtPrefix = "ext"

// DefaultMaxIssueDelay is the MaxIssueDelay of a samlidp.Provider or a samlsp.Provider that doesn't set one.
const DefaultMaxIssueDelay = 90 * time.Second

// DefaultValidDuration is how long we assert that the SP metadata is valid.
const DefaultValidDuration = time.Hour * 24 * 2

// DefaultCacheDuration is how long we ask the IDP to cache the SP metadata.
const DefaultCacheDuration = time.Hour * 24 * 1

// The defaults of a samlidp.ServiceProviderMetadataQuery, where they differ from those of a
// samlidp.ServiceProviderMetadataResolver.
const (
	// DefaultMetadataQueryRetryInterval is the time until a service provider is asked for again after it was not
	// found or the request failed.
	//
	// ASVS v5.0.0-13.2.6: the retry strategy for a service that is connected to must be the documented one, so a
	// failure is not asked for again at once.
	DefaultMetadataQueryRetryInterval = time.Minute

	// DefaultMetadataQueryFetchTimeout is the time the responder has to answer a request in full, which a user may be
	// waiting for.
	//
	// ASVS v5.0.0-13.2.6: a connection to another service must have its documented timeout.
	DefaultMetadataQueryFetchTimeout = 10 * time.Second

	// DefaultMetadataQueryMaxSize is the size of the largest answer that is read, which is the metadata of one entity.
	//
	// ASVS v5.0.0-15.2.2: what takes many resources must be bounded, here the memory that one answer of the responder
	// takes.
	DefaultMetadataQueryMaxSize int64 = 4 << 20

	// DefaultMetadataQueryMaxEntities is the number of service providers that are kept.
	//
	// ASVS v5.0.0-15.2.2: what takes many resources must be bounded, here what is kept for the entity IDs that anybody
	// can ask with.
	DefaultMetadataQueryMaxEntities = 1000

	// DefaultMetadataQueryMaxRequests is the number of requests that are made at the same time.
	//
	// ASVS v5.0.0-13.2.6: the number of parallel connections to another service must have a maximum.
	DefaultMetadataQueryMaxRequests = 10
)

// The defaults of a samlidp.ServiceProviderMetadataResolver.
const (
	// DefaultMetadataMaxValidity is how far in the future the validUntil of metadata may be, see
	// MetadataSource.MaxValidity. It is how long a key that was withdrawn can still be used by someone who
	// replays the last metadata that had it, and it is what large federations publish.
	DefaultMetadataMaxValidity = 14 * 24 * time.Hour

	// DefaultMetadataMinRefreshInterval is the least time between two requests to a source.
	//
	// ASVS v5.0.0-13.2.6: the retry strategy for a service that is connected to must be the documented one, which is no
	// sooner than this.
	DefaultMetadataMinRefreshInterval = 5 * time.Minute

	// DefaultMetadataMaxRefreshInterval is the most time between two requests to a source.
	DefaultMetadataMaxRefreshInterval = 4 * time.Hour

	// DefaultMetadataRefreshJitter is the part of the time until a refresh that is random.
	DefaultMetadataRefreshJitter = 0.1

	// DefaultMetadataFetchTimeout is the time a source has to answer a request in full.
	//
	// ASVS v5.0.0-13.2.6: a connection to another service must have its documented timeout.
	DefaultMetadataFetchTimeout = time.Minute

	// DefaultMetadataMaxSize is the size of the largest document that is read, which allows for the aggregate of
	// a large federation.
	//
	// ASVS v5.0.0-15.2.2: what takes many resources must be bounded, here the memory that one document takes.
	DefaultMetadataMaxSize int64 = 128 << 20
)

// maxServiceProviderEntityIDLength is the longest entity identifier of a service provider, in characters, which is the
// longest that the entityIDType of SAMLMeta §2.2.1 allows.
const maxServiceProviderEntityIDLength = 1024

// maxReceivedDebugLength is how much of the StatusMessage, and of the StatusDetail, of another party is kept.
const maxReceivedDebugLength = 1024

// StatusDetailDebugNamespace is the namespace of the Debug element, which holds the debug message of an error in the
// StatusDetail of a response when samlidp.Config.ExposeDebug is set.
const StatusDetailDebugNamespace = "urn:authelia:saml:2.0:status-detail"

// statusCodePrefix is the prefix of the status codes of SAMLCore, which the formatted error leaves out.
const statusCodePrefix = "urn:oasis:names:tc:SAML:2.0:status:"

// RandReader is the [io.Reader] that produces cryptographically random
// bytes when they are need by the library. The default value is
// [rand.Reader], but it can be replaced for testing.
//
// ASVS v5.0.0-11.5.1, v5.0.0-11.5.2: what must not be guessable must come from a cryptographically secure generator
// that also works securely under heavy demand, which crypto/rand is.
var RandReader = rand.Reader
