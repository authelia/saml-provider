// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"crypto/rand"
	"errors"
	"net/http"
	"regexp"
	"time"

	"authelia.com/provider/saml/internal/rsakey"
)

const (
	day   = 24 * time.Hour
	month = 30 * day  // Assumed to be 30 days.
	year  = 365 * day // Assumed to be non-leap year.
)

var (
	durationRegexp     = regexp.MustCompile(`^(-?)P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)D)?(?:T(.+))?$`)
	durationTimeRegexp = regexp.MustCompile(`^(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)(?:\.(\d+))?S)?$`)
)

// EncryptedNameIDFormat is the Format of a NameIDPolicy which requests that the identifier is sent as an EncryptedID
// (SAMLCore §3.4.1.1). It is never the Format of a NameID: the identifier that is encrypted has a format of its own,
// which the service provider can't choose (errata E6). A samlsp.Provider requests it with EncryptNameID, rather than as
// its AuthnNameIDFormat.
const EncryptedNameIDFormat NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted"

// ErrInsecureEndpoint is returned when the endpoint that a message would be sent to is not secure. See
// samlidp.Config.AllowInsecureServiceProviderEndpoints and samlsp.Config.AllowInsecureIdentityProviderEndpoints.
var ErrInsecureEndpoint = errors.New("the endpoint is not https")

// RedirectQueryFormField is the POST form field which re-presents a signed HTTP-Redirect request. See
// samlidp.AuthnRequest.RedirectQuery.
const RedirectQueryFormField = "SAMLRedirectQuery"

// ErrResponseNotBuilt is wrapped by an error of samlidp.AuthnRequest.WriteResponse that happened before anything was
// written, so the request can still be answered, such as with WriteErrorResponse. Any other error of WriteResponse may
// have happened after the body started.
var ErrResponseNotBuilt = errors.New("the response could not be built")

// ErrNoSession is returned by samlidp.Provider.MakeIDPInitiatedResponse when it is given no session, as there is then
// no principal to make an assertion about.
var ErrNoSession = errors.New("there is no session to make an assertion for")

// DefaultMinimumRSAKeySize is the shortest RSA key, in bits, that samlidp.DefaultEncryptionKeyEnforcer
// accepts unless its MinimumRSAKeySize is set. It follows NIST SP 800-131A, which disallows RSA keys
// shorter than 2048 bits for key transport.
const DefaultMinimumRSAKeySize = 2048

// MaximumRSAKeySize is the longest RSA key that is used, in bits, whether it is public or private, the key of this
// entity or of another, and in a certificate or a ds:KeyValue. Nothing is signed, verified, encrypted or decrypted with
// a longer one, and no option allows it. The cost of an operation with an RSA key grows with the square of its size,
// crypto/rsa has no limit of its own, and metadata can hold a key of millions of bits, with which a single operation
// takes seconds or more.
const MaximumRSAKeySize = rsakey.MaximumSize

// DefaultMinimumECKeySize is the size in bits of the smallest curve of an elliptic curve key that
// samlidp.DefaultEncryptionKeyEnforcer accepts unless its MinimumECKeySize is set. It is that of P-256, the smallest
// curve that the SAML V2.0 Deployment Profile for Federation Interoperability allows (SDP-MD07).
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

// ErrArtifactStoreFull is returned by samlidp.MemoryArtifactStore.SaveArtifact when the store holds its capacity of
// messages that have not expired. The response that was to be delivered by artifact is then not sent.
var ErrArtifactStoreFull = errors.New("the artifact store is full")

// DefaultMemoryArtifactStorePrincipalLimit is the PrincipalLimit of a samlidp.MemoryArtifactStore that doesn't set one.
// A service provider resolves an artifact as soon as it is delivered, so no user has nearly as many waiting.
const DefaultMemoryArtifactStorePrincipalLimit = 64

// ErrArtifactPrincipalLimit is returned by samlidp.MemoryArtifactStore.SaveArtifact when the store holds as many
// messages that have not expired as it allows for the principal, or without one. The response that was to be delivered
// by artifact is then not sent.
var ErrArtifactPrincipalLimit = errors.New("the artifact store holds as many messages as it allows for the principal")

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

const (
	// SignResponseAndAssertion signs the Response and the Assertion in it. It is the default, and satisfies a
	// service provider which verifies either.
	SignResponseAndAssertion ResponseSigning = iota

	// SignAssertion signs the Assertion and leaves the Response unsigned, for a service provider that can't
	// process a signed Response. A Response without an assertion, which reports an error, is still signed, and so
	// is one that carries ResponseExtensions, which the signature of the assertion doesn't cover, and one whose
	// assertion is encrypted with a block cipher in CBC mode, unless Issuance.AllowUnsignedCBC is set.
	SignAssertion

	// SignResponse signs the Response, and the Assertion only if the metadata of the service provider sets
	// WantAssertionsSigned. That is what SAML2Int requires: SDP-IDP09, "successful responses MUST be directly
	// signed using a <ds:Signature> element within the <samlp:Response> element", and SDP-MD01, by which the
	// "optional signing of assertions via the WantAssertionsSigned flag" is taken from metadata alone.
	SignResponse
)

const (
	// NoSignatureKeyName sends no KeyName. It is the default.
	NoSignatureKeyName SignatureKeyName = iota

	// SignatureKeyNameKeyID sends the SigningKey.ID of the key, which must then not be empty.
	SignatureKeyNameKeyID

	// SignatureKeyNameCertificateSubject sends the subject of the certificate of the key, as the distinguished name
	// that [pkix.Name.String] writes, which follows RFC 2253, for a service provider such as AD FS that identifies a
	// key that way. The subject must then not be empty.
	SignatureKeyNameCertificateSubject
)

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

// ErrPartialLogout is returned by LogoutSessionProvider.TerminateSession when the session at the
// identity provider has ended, but other session participants are known to remain logged in. The
// service provider receives a Success status with a PartialLogout second-level status.
//
// It is also returned by samlsp.Provider.ValidateLogoutResponseRequest, ValidateLogoutResponseForm and
// ValidateLogoutResponseRedirect for a valid response that has this status (SAMLCore §3.7.3.2).
var ErrPartialLogout = errors.New("other session participants were not logged out")

// ErrNotSessionParticipant is returned by samlidp.LogoutRequest.MatchesSession, wrapped, when the requesting service
// provider is not a participant of the session.
var ErrNotSessionParticipant = errors.New("the service provider is not a participant of the session")

// ErrCannotMatchSession is wrapped by the error of samlidp.LogoutRequest.MatchesSession when it can't tell whether the
// request names the session, because something it reads failed, such as the SessionParticipants of the session. It says
// nothing of whether the request names the session, and is answered as a failure of the identity provider.
var ErrCannotMatchSession = errors.New("cannot tell whether the logout request names the session")

// ErrNoLogoutResponse is the Reason of a participant of a parallel logout that had not answered when
// FinishParallelLogout was called.
var ErrNoLogoutResponse = errors.New("the service provider did not answer the logout request")

// ErrLogoutNotPropagated is wrapped by the error of StartLogout when the session at the identity provider was ended,
// but the logout could not begin, so no service provider was sent a LogoutRequest and each may still be logged in
// (SAMLProfiles §4.4). Nothing has been written to the response but headers, so the caller completes it.
var ErrLogoutNotPropagated = errors.New("the session was ended but the logout was not propagated to the service providers")

const (
	// LogoutOutcomePending means no result is known yet.
	LogoutOutcomePending LogoutOutcome = ""

	// LogoutOutcomeSuccess means the service provider reported that it ended the session.
	LogoutOutcomeSuccess LogoutOutcome = "success"

	// LogoutOutcomeFailed means the service provider reported a failure, or the request could not be completed.
	LogoutOutcomeFailed LogoutOutcome = "failed"

	// LogoutOutcomeSkipped means no LogoutRequest was sent to the service provider.
	LogoutOutcomeSkipped LogoutOutcome = "skipped"
)

// ErrLogoutStateConflict is wrapped by the error of LogoutStateProvider.SaveLogoutState when the stored state is not
// the revision that state follows, as another request has advanced, finished or abandoned the logout.
var ErrLogoutStateConflict = errors.New("the logout state was changed by another request")

// ErrIDPMetadataExpired is returned by a samlsp.Provider for what can't be done because the validUntil of the metadata
// of the identity provider, or that of each IDPSSODescriptor in it, has passed. See
// samlsp.Config.AllowExpiredIDPMetadata.
var ErrIDPMetadataExpired = errors.New("the metadata of the identity provider has expired")

// ErrServiceProviderMetadataExpired is the cause of the ErrUnknownServiceProvider of a message whose Issuer is a
// service provider that the ServiceProviderProvider has metadata for, but whose validUntil, or that of every
// SPSSODescriptor in it, has passed. That metadata is invalid and must not be used (SAMLMeta §4.3.2, errata E94),
// so the service provider is unknown to the other party, which is answered as one that isn't registered is: Requester
// with RequestDenied (SAMLCore §3.2.2.2). The cause is only for the application, such as its HTTPErrorHandler, which
// can tell with [errors.Is] that the registration is stale rather than missing. An error that wraps it also wraps
// [os.ErrNotExist], and a ServiceProviderProvider may return such an error for metadata that it knows has expired.
var ErrServiceProviderMetadataExpired = errors.New("the metadata of the service provider has expired")

// ErrPersistentNameIDConflict is wrapped by the error of PersistentNameIDStore.SavePersistentNameID when the stored
// record is not the revision that record follows, as another request has changed it.
var ErrPersistentNameIDConflict = errors.New("the persistent NameID was changed by another request")

// ErrSessionParticipantsClosed may be returned by SessionParticipantProvider.AddSessionParticipant for a session whose
// participants were closed by CloseSessionParticipants.
var ErrSessionParticipantsClosed = errors.New("the session is being logged out and takes no more participants")

// ErrReplayStoreFull is returned by MemoryReplayStore.Consume when the store holds its capacity of keys that
// have not yet expired. The identity provider and the service provider treat it like any other failure of the store,
// and refuse the message.
var ErrReplayStoreFull = errors.New("the replay store is full")

// DefaultMemoryReplayStoreCapacity is the capacity of the MemoryReplayStore that a samlidp.Provider or a
// samlsp.Provider uses when it has no ReplayStore. Each key takes roughly 250 bytes, so a full store takes roughly 16
// MB.
const DefaultMemoryReplayStoreCapacity = 65536

// ErrReplayPrincipalLimit is returned by MemoryReplayStore.ConsumeForPrincipal when the store holds as many keys that
// have not yet expired as it allows for the principal. The identity provider treats it like any other failure of the
// store, and refuses the message.
var ErrReplayPrincipalLimit = errors.New("the replay store holds as many keys as it allows for the principal")

// DefaultMemoryReplayStorePrincipalLimit is the PrincipalLimit of a MemoryReplayStore that doesn't set one. A key of an
// AuthnRequest is held for up to ten and a half minutes with the default MaxIssueDelay and MaxClockSkew, in which no
// user logs in to nearly as many service providers, and it takes hundreds of users to fill a store of the default
// capacity.
const DefaultMemoryReplayStorePrincipalLimit = 256

// ErrReplayServiceProviderLimit is returned by MemoryReplayStore.ConsumeForServiceProvider when the store holds as many
// keys that have not yet expired as it allows for the service provider. The identity provider treats it like any other
// failure of the store, and refuses the message.
var ErrReplayServiceProviderLimit = errors.New("the replay store holds as many keys as it allows for the service provider")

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

const (
	// MessageReceived is a message that a service provider sent to the identity provider.
	MessageReceived MessageDirection = "received"

	// MessageSent is a message that the identity provider sent to a service provider.
	MessageSent MessageDirection = "sent"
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

const (
	// SubjectIDRequirementUnspecified is that of a service provider which doesn't signal a requirement, or
	// doesn't signal exactly one that the profile defines. SAML2Int (SDP-IDP17) then leaves the identity provider
	// free to state either attribute, both or neither.
	SubjectIDRequirementUnspecified SubjectIDRequirement = ""

	// SubjectIDRequirementSubjectID requires the subject-id attribute.
	SubjectIDRequirementSubjectID SubjectIDRequirement = "subject-id"

	// SubjectIDRequirementPairwiseID requires the pairwise-id attribute.
	SubjectIDRequirementPairwiseID SubjectIDRequirement = "pairwise-id"

	// SubjectIDRequirementNone requires neither attribute.
	SubjectIDRequirementNone SubjectIDRequirement = "none"

	// SubjectIDRequirementAny requires either attribute, whichever the identity provider chooses.
	SubjectIDRequirementAny SubjectIDRequirement = "any"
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

// The operations. An identity provider reports one event of these kinds for each request that it has finished
// with: OutcomeSuccess when it was answered as asked, OutcomeFailure with the error otherwise, and
// OutcomeWarning when it was answered with less than was asked, as a partial logout is. A request that is
// handed to the SessionProvider, such as to show a login form, is not finished and reports nothing.
const (
	// EventSSO is an AuthnRequest at ServeSSO.
	EventSSO EventKind = "sso"

	// EventIDPInitiatedSSO is a response without a request, from ServeIDPInitiated.
	EventIDPInitiatedSSO EventKind = "idp_initiated_sso"

	// EventECP is an AuthnRequest at ServeECP.
	EventECP EventKind = "ecp"

	// EventLogout is a LogoutRequest of a service provider, at ServeSLO or ServeSOAPLogout, and a logout that
	// the identity provider started with StartLogout, once it has ended.
	EventLogout EventKind = "logout"

	// EventLogoutPropagation is the logout of one session participant during a logout: its LogoutResponse at ServeSLO,
	// or the exchange with it over SOAP. The samlsp.Provider is the participant.
	EventLogoutPropagation EventKind = "logout_propagation"

	// EventArtifactResolve is an ArtifactResolve at ServeArtifactResolution. An artifact that is not resolved is
	// answered with success and no message, and is reported as OutcomeWarning with the reason.
	EventArtifactResolve EventKind = "artifact_resolve"

	// EventAttributeQuery is an AttributeQuery at ServeAttributeQuery.
	EventAttributeQuery EventKind = "attribute_query"

	// EventAuthnQuery is an AuthnQuery at ServeAuthnQuery.
	EventAuthnQuery EventKind = "authn_query"

	// EventAssertionIDRequest is an AssertionIDRequest at ServeAssertionIDRequest.
	EventAssertionIDRequest EventKind = "assertion_id_request"

	// EventAssertionURI is a request for an assertion by its ID at ServeAssertionURI, on the SAML URI binding.
	EventAssertionURI EventKind = "assertion_uri"

	// EventNameIDManagement is a ManageNameIDRequest at ServeManageNameID or ServeSOAPManageNameID.
	EventNameIDManagement EventKind = "name_id_management"

	// EventNameIDMapping is a NameIDMappingRequest at ServeNameIDMapping.
	EventNameIDMapping EventKind = "name_id_mapping"

	// EventMetadata is a request for the metadata of the identity provider at ServeMetadata, which is only
	// reported when it fails.
	EventMetadata EventKind = "metadata"

	// EventMetadataRefresh is a refresh of a source of a samlidp.ServiceProviderMetadataResolver or of an
	// samlsp.IdentityProviderMetadataResolver, or a request of a samlidp.ServiceProviderMetadataQuery, which is only
	// reported when it fails.
	EventMetadataRefresh EventKind = "metadata_refresh"
)

// ErrOperationPanicked is the Err of the OperationResult of an operation that panicked. The panic is not recovered, so
// it is never returned.
var ErrOperationPanicked = errors.New("the operation panicked")

// The things that go wrong within an operation without failing it. They are reported with OutcomeWarning.
const (
	// EventAlgorithmFallback is a signature or an encryption for which no algorithm was negotiated with the
	// service provider, so that a default was used.
	EventAlgorithmFallback EventKind = "algorithm_fallback"

	// EventSessionTermination is a session that the SessionProvider could not end during a logout.
	EventSessionTermination EventKind = "session_termination"

	// EventAttributeRelease is an attribute, or a subject identifier, that was left out of an assertion.
	EventAttributeRelease EventKind = "attribute_release"

	// EventPrincipalUnidentified is a request whose principal could not be identified, such as one with an
	// EncryptedID that can't be decrypted, which is answered like one that names nobody.
	EventPrincipalUnidentified EventKind = "principal_unidentified"

	// EventStore is a failure to save or delete something that the operation could do without: a stored
	// artifact or assertion, the state of a logout, or what a provider knows of a NameID.
	EventStore EventKind = "store"

	// EventMetadataExpired is a service provider whose metadata the ServiceProviderProvider returned although
	// it has expired, which is then unknown.
	EventMetadataExpired EventKind = "metadata_expired"

	// EventMetadataMismatch is a service provider for which the ServiceProviderProvider returned the metadata of
	// an entity with another entity ID, which is then unknown.
	EventMetadataMismatch EventKind = "metadata_mismatch"

	// EventStatusDetail is a child of the StatusDetail of an error that was left out of the response, as
	// StatusError.WithStatusDetail describes.
	EventStatusDetail EventKind = "status_detail"

	// EventLogoutContext is a service provider that started a logout which could not be answered in the context that
	// samlidp.Config.LogoutContext derives for it, as the identity provider has another entity ID there than the one it
	// asked, and which is answered in the context of the request instead.
	EventLogoutContext EventKind = "logout_context"
)

const (
	// OutcomeSuccess is an operation that did what was asked.
	OutcomeSuccess Outcome = "success"

	// OutcomeWarning is an operation that did less than was asked, or something that went wrong without
	// failing an operation.
	OutcomeWarning Outcome = "warning"

	// OutcomeFailure is an operation that failed.
	OutcomeFailure Outcome = "failure"
)

// MaxRelayStateLength is the length in bytes that a RelayState must not exceed (SAMLBind §3.4.3, §3.5.3, §3.6.3.1).
const MaxRelayStateLength = 80

// ErrRelayStateTooLong is matched by the error for a message that would be sent with a RelayState that is longer than
// MaxRelayStateLength. See samlsp.Config.AllowLongRelayState and samlidp.Config.AllowLongRelayState.
var ErrRelayStateTooLong = errors.New("saml: the RelayState is too long")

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

// Name ID formats.
const (
	UnspecifiedNameIDFormat  NameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
	TransientNameIDFormat    NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	EmailAddressNameIDFormat NameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	PersistentNameIDFormat   NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	EntityNameIDFormat       NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
)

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
	DefaultMetadataQueryRetryInterval = time.Minute

	// DefaultMetadataQueryFetchTimeout is the time the responder has to answer a request in full, which a user may be
	// waiting for.
	DefaultMetadataQueryFetchTimeout = 10 * time.Second

	// DefaultMetadataQueryMaxSize is the size of the largest answer that is read, which is the metadata of one entity.
	DefaultMetadataQueryMaxSize int64 = 4 << 20

	// DefaultMetadataQueryMaxEntities is the number of service providers that are kept.
	DefaultMetadataQueryMaxEntities = 1000

	// DefaultMetadataQueryMaxRequests is the number of requests that are made at the same time.
	DefaultMetadataQueryMaxRequests = 10
)

// The defaults of a samlidp.ServiceProviderMetadataResolver.
const (
	// DefaultMetadataMaxValidity is how far in the future the validUntil of metadata may be, see
	// MetadataSource.MaxValidity. It is how long a key that was withdrawn can still be used by someone who
	// replays the last metadata that had it, and it is what large federations publish.
	DefaultMetadataMaxValidity = 14 * 24 * time.Hour

	// DefaultMetadataMinRefreshInterval is the least time between two requests to a source.
	DefaultMetadataMinRefreshInterval = 5 * time.Minute

	// DefaultMetadataMaxRefreshInterval is the most time between two requests to a source.
	DefaultMetadataMaxRefreshInterval = 4 * time.Hour

	// DefaultMetadataRefreshJitter is the part of the time until a refresh that is random.
	DefaultMetadataRefreshJitter = 0.1

	// DefaultMetadataFetchTimeout is the time a source has to answer a request in full.
	DefaultMetadataFetchTimeout = time.Minute

	// DefaultMetadataMaxSize is the size of the largest document that is read, which allows for the aggregate of
	// a large federation.
	DefaultMetadataMaxSize int64 = 128 << 20
)

// maxServiceProviderEntityIDLength is the longest entity identifier of a service provider, in characters, which is the
// longest that the entityIDType of SAMLMeta §2.2.1 allows.
const maxServiceProviderEntityIDLength = 1024

// The errors of this package. Each is a template: add what is known of the failure with WithDebugf, WithWrap
// and the other With methods, which return a copy.
var (
	// ErrServerError is a failure of the identity provider itself, such as of a store or of a signing key. It
	// is also what ToStatusError makes of an error that is not a StatusError.
	ErrServerError = &StatusError{
		ErrorField:         "server_error",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the request could not be processed",
		HTTPStatusField:    http.StatusInternalServerError,
	}

	// ErrNotImplemented is a request for something that this identity provider is not set up to do, such as a
	// query when there is no QuerySessionProvider.
	ErrNotImplemented = &StatusError{
		ErrorField:         "not_implemented",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusRequestUnsupported,
		StatusMessageField: "the request is not supported by the identity provider",
		HTTPStatusField:    http.StatusNotImplemented,
	}

	// ErrMalformedRequest is a message that could not be read: it is too large, is not encoded as its binding
	// requires, is not the XML of the message that is expected, or has no usable ID or Issuer.
	ErrMalformedRequest = &StatusError{
		ErrorField:         "malformed_request",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the message could not be read",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInvalidRequest is a request that was read, and verified where that is required, but lacks something
	// that its protocol requires, such as the Subject of a query.
	ErrInvalidRequest = &StatusError{
		ErrorField:         "invalid_request",
		TopLevelField:      StatusRequester,
		StatusMessageField: "the request is not valid",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrUnknownServiceProvider is a message whose Issuer is not a service provider that the
	// ServiceProviderProvider has current metadata for.
	ErrUnknownServiceProvider = &StatusError{
		ErrorField:         "unknown_service_provider",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the service provider is unknown",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInvalidSignature is a message whose signature could not be verified with the keys in the metadata of
	// its issuer, or is not made as the bindings and the signature policy require.
	ErrInvalidSignature = &StatusError{
		ErrorField:         "invalid_signature",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the signature of the message could not be verified",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrSignatureRequired is a message that is not signed and must be.
	ErrSignatureRequired = &StatusError{
		ErrorField:         "signature_required",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the message must be signed",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrNoResponseEndpoint is a request that can't be answered, because the metadata of the service provider
	// has no endpoint that the response can be sent to: none that the request names, none with a supported
	// binding, or none that is secure.
	ErrNoResponseEndpoint = &StatusError{
		ErrorField:         "no_response_endpoint",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the service provider has no endpoint that the response can be sent to",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrRequestDenied is a request that the identity provider refuses, for a reason that has no error of its
	// own.
	ErrRequestDenied = &StatusError{
		ErrorField:         "request_denied",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the request was denied",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrRequestNotCurrent is a request that is older than it may be, or that was issued in the future, with
	// MaxClockSkew allowed for.
	ErrRequestNotCurrent = &StatusError{
		ErrorField:         "request_not_current",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the request has expired or is not yet valid",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrDestinationMismatch is a message whose Destination is not the endpoint that it was received at, or an
	// assertion whose Recipient is not the AcsURL of the service provider.
	ErrDestinationMismatch = &StatusError{
		ErrorField:         "destination_mismatch",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the message was sent to another destination than it names",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrReplayed is returned by ReplayStore.Consume when the key has already been consumed and has not yet
	// expired, and is the error of a request that is refused for that reason (SAMLSec §6.1.2).
	ErrReplayed = &StatusError{
		ErrorField:         "replayed",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the message has already been used",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrRequestUnsupported is a request that asks for something which this package does not support, such as
	// a principal identified with a BaseID, or which is not the message that the endpoint serves.
	ErrRequestUnsupported = &StatusError{
		ErrorField:         "request_unsupported",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestUnsupported,
		StatusMessageField: "the request is not supported",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrVersionMismatch is a request whose version is not 2.0, and is not a later or an earlier major version
	// either, which are ErrRequestVersionTooHigh and ErrRequestVersionTooLow.
	ErrVersionMismatch = &StatusError{
		ErrorField:         "version_mismatch",
		TopLevelField:      StatusVersionMismatch,
		StatusMessageField: "the version of the request is not supported",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrRequestVersionTooHigh is a request of a later major version than 2.
	ErrRequestVersionTooHigh = &StatusError{
		ErrorField:         "request_version_too_high",
		TopLevelField:      StatusVersionMismatch,
		SecondLevelField:   StatusRequestVersionTooHigh,
		StatusMessageField: "the version of the request is too high",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrRequestVersionTooLow is a request of an earlier major version than 2.
	ErrRequestVersionTooLow = &StatusError{
		ErrorField:         "request_version_too_low",
		TopLevelField:      StatusVersionMismatch,
		SecondLevelField:   StatusRequestVersionTooLow,
		StatusMessageField: "the version of the request is too low",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrUnsupportedBinding is an AuthnRequest whose ProtocolBinding is not one that the identity provider can
	// send the response with.
	ErrUnsupportedBinding = &StatusError{
		ErrorField:         "unsupported_binding",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusUnsupportedBinding,
		StatusMessageField: "the response cannot be sent with the requested binding",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInvalidNameIDPolicy is returned when the NameIDPolicy of a request cannot be satisfied.
	ErrInvalidNameIDPolicy = &StatusError{
		ErrorField:         "invalid_name_id_policy",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusInvalidNameIDPolicy,
		StatusMessageField: "the NameIDPolicy cannot be satisfied",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrUnknownPrincipal is returned by a samlidp.NameIDManagementProvider or a samlidp.NameIDMappingProvider which
	// doesn't recognize the principal that a request names, and is the error of every request whose principal is not
	// one that the requester shares with the identity provider.
	ErrUnknownPrincipal = &StatusError{
		ErrorField:         "unknown_principal",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusUnknownPrincipal,
		StatusMessageField: "the principal is unknown",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInvalidAttribute is an AttributeQuery which lists an attribute with no Name, or the same one twice.
	ErrInvalidAttribute = &StatusError{
		ErrorField:         "invalid_attribute",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusInvalidAttrNameOrValue,
		StatusMessageField: "the request names an attribute that is not valid",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrTooManyResponses is a request for more than the identity provider returns in one response.
	ErrTooManyResponses = &StatusError{
		ErrorField:         "too_many_responses",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusTooManyResponses,
		StatusMessageField: "the request asks for more than one response can hold",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrAuthnFailed is a request for which the principal could not be authenticated as it asks: with
	// ForceAuthn when the SessionProvider can't, or as the Subject that it names.
	ErrAuthnFailed = &StatusError{
		ErrorField:         "authn_failed",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusAuthnFailed,
		StatusMessageField: "the principal could not be authenticated",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrNoPassive is a request with IsPassive for a principal that can't be authenticated passively.
	ErrNoPassive = &StatusError{
		ErrorField:         "no_passive",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusNoPassive,
		StatusMessageField: "the principal cannot be authenticated passively",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrNoAuthnContext is a request whose RequestedAuthnContext the authentication of the session does not
	// satisfy.
	ErrNoAuthnContext = &StatusError{
		ErrorField:         "no_authn_context",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusNoAuthnContext,
		StatusMessageField: "the requested authentication context cannot be satisfied",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrNoAvailableIDP is for an identity provider that proxies, when none of the identity providers that the
	// Scoping of the request lists is available.
	ErrNoAvailableIDP = &StatusError{
		ErrorField:         "no_available_idp",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusNoAvailableIDP,
		StatusMessageField: "none of the identity providers that the request lists is available",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrNoSupportedIDP is for an identity provider that proxies, when it supports none of the identity
	// providers that the Scoping of the request lists.
	ErrNoSupportedIDP = &StatusError{
		ErrorField:         "no_supported_idp",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusNoSupportedIDP,
		StatusMessageField: "none of the identity providers that the request lists is supported",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrProxyCountExceeded is for an identity provider that proxies, when the ProxyCount of the request does
	// not allow it to.
	ErrProxyCountExceeded = &StatusError{
		ErrorField:         "proxy_count_exceeded",
		TopLevelField:      StatusResponder,
		SecondLevelField:   StatusProxyCountExceeded,
		StatusMessageField: "the request does not allow the authentication to be proxied",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrRequiredAttributeUnavailable is returned by samlidp.DefaultAssertionMaker when the service provider requires
	// an attribute, or a subject identifier, that can't be released to it.
	ErrRequiredAttributeUnavailable = &StatusError{
		ErrorField:         "required_attribute_unavailable",
		TopLevelField:      StatusResponder,
		StatusMessageField: "an attribute that the service provider requires cannot be released",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrLogoutNotFound is a LogoutResponse for a logout that is unknown, has expired, or has no request
	// outstanding.
	ErrLogoutNotFound = &StatusError{
		ErrorField:         "logout_not_found",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the logout that the response is for is not in progress",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrLogoutResponseUncorrelated is returned by samlidp.LogoutResponse.Validate for a response that is not the
	// answer to the outstanding request of the logout: one with another InResponseTo, or from another issuer.
	ErrLogoutResponseUncorrelated = &StatusError{
		ErrorField:         "logout_response_uncorrelated",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the response is not to the outstanding logout request",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInvalidResponse is a response of another party that could not be accepted, such as the LogoutResponse
	// of a session participant whose signature is not valid.
	ErrInvalidResponse = &StatusError{
		ErrorField:         "invalid_response",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the response of the other party is not valid",
		HTTPStatusField:    http.StatusBadGateway,
	}

	// ErrResponseExpired is a response or an assertion that is older than MaxIssueDelay, or whose NotOnOrAfter has
	// passed, with MaxClockSkew allowed for. If it was just issued, the clocks of the two providers differ.
	ErrResponseExpired = &StatusError{
		ErrorField:         "response_expired",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the response has expired",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrResponseNotYetValid is a response or an assertion that was issued in the future, or whose NotBefore has not
	// been reached, with MaxClockSkew allowed for. The clocks of the two providers differ.
	ErrResponseNotYetValid = &StatusError{
		ErrorField:         "response_not_yet_valid",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the response is not valid yet",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrIssuerMismatch is a response, an assertion or an artifact of another issuer than the identity provider that
	// the service provider has the metadata of.
	ErrIssuerMismatch = &StatusError{
		ErrorField:         "issuer_mismatch",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the response is not from the identity provider",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrInResponseToMismatch is a response or an assertion that does not answer an outstanding request. It can be one
	// that the user started in another browser or went back to, or one that nobody asked for while
	// samlsp.Config.AllowIDPInitiated is not set.
	ErrInResponseToMismatch = &StatusError{
		ErrorField:         "in_response_to_mismatch",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the response is not to an outstanding request",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrAudienceMismatch is an assertion whose AudienceRestriction does not have the service provider in it, or that
	// has none, or that samlsp.Config.ValidateAudienceRestriction refused.
	ErrAudienceMismatch = &StatusError{
		ErrorField:         "audience_mismatch",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the assertion is not for the service provider",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrAuthnContextMismatch is an assertion that has no AuthnStatement which satisfies the RequestedAuthnContext of
	// the service provider, such as one for a password when it asks for a second factor.
	ErrAuthnContextMismatch = &StatusError{
		ErrorField:         "authn_context_mismatch",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the user did not authenticate in the way that the service provider requires",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrNameIDPolicyNotMet is an assertion whose identifier is not as the service provider requested: its Format is
	// not samlsp.Config.AuthnNameIDFormat, or it is not encrypted although samlsp.Config.EncryptNameID is set.
	ErrNameIDPolicyNotMet = &StatusError{
		ErrorField:         "name_id_policy_not_met",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the name identifier is not of the kind that the service provider requested",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrAuthnTooOld is an assertion of a user who authenticated longer ago than samlsp.Config.MaxAuthnAge allows, or
	// MaxIssueDelay when samlsp.Config.ForceAuthn is set without it, with MaxClockSkew allowed for.
	ErrAuthnTooOld = &StatusError{
		ErrorField:         "authn_too_old",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the user authenticated too long ago",
		HTTPStatusField:    http.StatusForbidden,
	}

	// ErrDecryptionFailed is an encrypted assertion, or an encrypted part of one, that the service provider did not
	// decrypt: none of its keys can, or the algorithm is not one that it accepts.
	ErrDecryptionFailed = &StatusError{
		ErrorField:         "decryption_failed",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the assertion could not be decrypted",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrArtifactResolution is an artifact that could not be exchanged for the message it stands for: the metadata of
	// the identity provider has no usable endpoint for it, or the endpoint could not be reached or did not answer with
	// an HTTP status of 200.
	ErrArtifactResolution = &StatusError{
		ErrorField:         "artifact_resolution_failed",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the artifact could not be resolved",
		HTTPStatusField:    http.StatusBadGateway,
	}

	// ErrAttributeQuery is an attribute query that could not be sent or had no answer: the metadata of the identity
	// provider has no usable endpoint for it, or the endpoint could not be reached or did not answer with an HTTP
	// status of 200.
	ErrAttributeQuery = &StatusError{
		ErrorField:         "attribute_query_failed",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the attributes could not be queried",
		HTTPStatusField:    http.StatusBadGateway,
	}

	// ErrAuthnQuery is an authentication query that could not be sent or had no answer: the metadata of the identity
	// provider has no usable endpoint for it, or the endpoint could not be reached or did not answer with an HTTP
	// status of 200.
	ErrAuthnQuery = &StatusError{
		ErrorField:         "authn_query_failed",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the authentications could not be queried",
		HTTPStatusField:    http.StatusBadGateway,
	}

	// ErrAssertionIDRequest is an assertion ID request that could not be sent or had no answer: the metadata of the
	// identity provider has no usable endpoint for it, or the endpoint could not be reached or did not answer with an
	// HTTP status of 200.
	ErrAssertionIDRequest = &StatusError{
		ErrorField:         "assertion_id_request_failed",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the assertions could not be requested",
		HTTPStatusField:    http.StatusBadGateway,
	}

	// ErrUntrustedCertificate is a hint at why a message is refused with ErrInvalidSignature, which the error then
	// matches as well: the message names a certificate whose key is not one of those that the service provider trusts,
	// as it does when the identity provider has changed its key and the metadata that the service provider has of it is
	// old.
	//
	// Nothing has authenticated that certificate, as the signature is not valid, so anyone can cause this error. It is
	// for telling an operator to look at the metadata, and is never a reason to trust the certificate.
	ErrUntrustedCertificate = &StatusError{
		ErrorField:         "untrusted_certificate",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the message names a certificate that is not trusted",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrCertificateNotCurrent is why a message is refused with ErrInvalidSignature, which the error then matches as
	// well: the signature was made with the key of a certificate that the service provider trusts, but which has
	// expired or is not valid yet. See samlsp.Config.IgnoreSigningCertificateValidityPeriod.
	//
	// A message that samlsp.Config.SignatureVerifier refuses doesn't match this or ErrUntrustedCertificate, as only the
	// verifier knows why: its own error is in the chain of ErrInvalidSignature.
	ErrCertificateNotCurrent = &StatusError{
		ErrorField:         "certificate_not_current",
		TopLevelField:      StatusRequester,
		SecondLevelField:   StatusRequestDenied,
		StatusMessageField: "the certificate of the signature has expired or is not valid yet",
		HTTPStatusField:    http.StatusBadRequest,
	}

	// ErrReceivedStatus is the error that StatusErrorFromStatus returns for the status of another party.
	ErrReceivedStatus = &StatusError{
		ErrorField:         "received_status",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the other party answered with a status that is not success",
		HTTPStatusField:    http.StatusBadGateway,
	}
)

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
var RandReader = rand.Reader
