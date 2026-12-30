// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"errors"
	"net/http"
)

// ErrInsecureEndpoint is returned when the endpoint that a message would be sent to is not secure. See
// samlidp.Config.AllowInsecureServiceProviderEndpoints and samlsp.Config.AllowInsecureIdentityProviderEndpoints.
var ErrInsecureEndpoint = errors.New("the endpoint is not https")

// ErrResponseNotBuilt is wrapped by an error of samlidp.AuthnRequest.WriteResponse that happened before anything was
// written, so the request can still be answered, such as with WriteErrorResponse. Any other error of WriteResponse may
// have happened after the body started.
var ErrResponseNotBuilt = errors.New("the response could not be built")

// ErrNoSession is returned by samlidp.Provider.MakeIDPInitiatedResponse when it is given no session, as there is then
// no principal to make an assertion about.
var ErrNoSession = errors.New("there is no session to make an assertion for")

// ErrArtifactStoreFull is returned by samlidp.MemoryArtifactStore.SaveArtifact when the store holds its capacity of
// messages that have not expired. The response that was to be delivered by artifact is then not sent.
var ErrArtifactStoreFull = errors.New("the artifact store is full")

// ErrArtifactPrincipalLimit is returned by samlidp.MemoryArtifactStore.SaveArtifact when the store holds as many
// messages that have not expired as it allows for the principal, or without one. The response that was to be delivered
// by artifact is then not sent.
var ErrArtifactPrincipalLimit = errors.New("the artifact store holds as many messages as it allows for the principal")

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

// ErrReplayPrincipalLimit is returned by MemoryReplayStore.ConsumeForPrincipal when the store holds as many keys that
// have not yet expired as it allows for the principal. The identity provider treats it like any other failure of the
// store, and refuses the message.
var ErrReplayPrincipalLimit = errors.New("the replay store holds as many keys as it allows for the principal")

// ErrReplayServiceProviderLimit is returned by MemoryReplayStore.ConsumeForServiceProvider when the store holds as many
// keys that have not yet expired as it allows for the service provider. The identity provider treats it like any other
// failure of the store, and refuses the message.
var ErrReplayServiceProviderLimit = errors.New("the replay store holds as many keys as it allows for the service provider")

// ErrOperationPanicked is the Err of the OperationResult of an operation that panicked. The panic is not recovered, so
// it is never returned.
var ErrOperationPanicked = errors.New("the operation panicked")

// ErrRelayStateTooLong is matched by the error for a message that would be sent with a RelayState that is longer than
// MaxRelayStateLength. See samlsp.Config.AllowLongRelayState and samlidp.Config.AllowLongRelayState.
var ErrRelayStateTooLong = errors.New("saml: the RelayState is too long")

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

	// ErrAssertedSessionExpired is an assertion for a session at the identity provider that is over: the SessionNotOnOrAfter
	// of one of its AuthnStatements has passed, with MaxClockSkew allowed for, and
	// samlsp.Config.IgnoreSessionNotOnOrAfter is not set.
	ErrAssertedSessionExpired = &StatusError{
		ErrorField:         "asserted_session_expired",
		TopLevelField:      StatusResponder,
		StatusMessageField: "the session at the identity provider has expired",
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
