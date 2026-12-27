// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// PersistentNameIDProvider is a NameIDProvider that issues persistent NameIDs (SAMLCore §8.3.7), and leaves every
// other format to Fallback, so that it is the one provider of an identity provider. It keeps nothing: the
// identifier of a principal for a service provider or affiliation is derived from Secret, as the HMAC-SHA256 of
// the entity ID of the identity provider, the SPNameQualifier and the key of the principal, in lowercase base32,
// which is 52 characters. It is the same in every session, differs for each service provider, and says nothing of
// the principal to anyone without the secret. The members of an affiliation which name it in the SPNameQualifier
// of their NameIDPolicy share one.
//
// AllowCreate is not checked. A derived identifier exists from the moment the secret does, so issuing one creates
// nothing, and without a store the provider can't tell whether the service provider has seen it before. Use
// ManagedPersistentNameIDProvider to honour it, or Config.NameIDPolicyEnforcer to decide for each service provider.
//
// The secret can't be changed without changing every identifier at every service provider, so it must be kept for
// as long as the accounts that the identifiers name. The identifiers can't be mapped back to a principal, so this
// provider serves neither name identifier management nor mapping, which ManagedPersistentNameIDProvider does.
//
// It is also a PairwiseIDProvider when Scope is set.
type PersistentNameIDProvider struct {
	// Secret keys the derivation. It is required, and must be at least 32 bytes from a cryptographic random
	// source. Anyone who has it and knows the key of a principal can compute the identifiers of that principal.
	//
	// DEFAULT MISS ASVS v5.0.0-11.2.2, v5.0.0-13.3.4: it should be possible to replace a secret, but a new one changes
	// every identifier that is derived. ManagedPersistentNameIDProvider keeps those that it stored.
	Secret []byte

	// Principal returns the key of the principal of the session, which the identifiers are derived from. It must
	// never change for a principal and never be given to another, so it can't be an email address or the NameID
	// of the session. If it is nil the key is Session.PrincipalKey, or Session.SubjectID if that is empty, or
	// Session.UserName if both are, which is only suitable if a user is never renamed and a name is never used
	// again. A session with no key is refused a persistent identifier. Changing what this returns for a principal,
	// which includes starting to set Session.PrincipalKey or Session.SubjectID, changes every identifier of that
	// principal: one derived is derived anew, and one that a ManagedPersistentNameIDProvider stored is stored under
	// the old key, so it is no longer found and is issued again only if a new one may be created. An application
	// must keep the key of a principal, or move its stored records to the new key, before it changes what is used.
	Principal func(session *saml.Session) string

	// Fallback issues every format but persistent. Defaults to DefaultNameIDProvider, which issues random
	// transient identifiers and the NameID of the session in the format of the session.
	Fallback NameIDProvider

	// Scope is the scope of the pairwise-id attribute, such as example.com, which is the uniqueID of the
	// principal for the service provider, then "@", then this. It should be a domain that the organization of
	// the identity provider controls. If it is empty there is no pairwise-id. See PairwiseIDProvider.
	Scope string
}

// Validate returns an error if the provider can't issue identifiers as it is configured, which an application can
// check when it starts.
func (p PersistentNameIDProvider) Validate() error {
	if len(p.Secret) < minPersistentNameIDSecretLength {
		return fmt.Errorf("the Secret of the persistent NameID provider must be at least %d bytes", minPersistentNameIDSecretLength)
	}

	if p.Scope != "" && !subjectIdentifierScope.MatchString(p.Scope) {
		return errors.New("the Scope of the persistent NameID provider is not a valid scope of a subject identifier")
	}

	return nil
}

// NameIDFormats implements NameIDProvider. It returns persistent, then the formats of Fallback.
func (p PersistentNameIDProvider) NameIDFormats(ctx context.Context) []string {
	formats := []string{string(saml.PersistentNameIDFormat)}

	for _, format := range p.fallback().NameIDFormats(ctx) {
		if !slices.Contains(formats, format) {
			formats = append(formats, format)
		}
	}

	return formats
}

// NameID implements NameIDProvider. A persistent NameID is derived, whatever req.AllowCreate is, and carries
// req.NameQualifier and req.SPNameQualifier. Any other format is issued by Fallback.
func (p PersistentNameIDProvider) NameID(ctx context.Context, r *http.Request, req NameIDRequest, session *saml.Session) (*saml.NameID, error) {
	if req.Format != string(saml.PersistentNameIDFormat) {
		return p.fallback().NameID(ctx, r, req, session)
	}

	principal, err := p.requestPrincipal(req, session)
	if err != nil {
		return nil, err
	}

	value, err := p.derive(req.NameQualifier, req.SPNameQualifier, principal, 0)
	if err != nil {
		return nil, err
	}

	return persistentNameID(req.NameQualifier, req.SPNameQualifier, value, ""), nil
}

// PairwiseID implements PairwiseIDProvider. The uniqueID is the identifier that is derived for the principal
// and the entity ID of the service provider, which is the value of the persistent NameID that this provider issues
// to it, so a service provider that moves from one to the other finds its accounts. It is not qualified by an
// affiliation, and doesn't change when the NameID is terminated. It returns "" if Scope is empty or the session
// has no key of the principal.
func (p PersistentNameIDProvider) PairwiseID(_ context.Context, _ *http.Request, idpEntityID string, serviceProvider *saml.EntityDescriptor, session *saml.Session) (string, error) {
	if p.Scope == "" {
		return "", nil
	}

	if !subjectIdentifierScope.MatchString(p.Scope) {
		return "", errors.New("the Scope of the persistent NameID provider is not a valid scope of a subject identifier")
	}

	if idpEntityID == "" || serviceProvider == nil || serviceProvider.EntityID == "" {
		return "", errors.New("cannot derive a pairwise-id without the entity IDs of the identity provider and the service provider")
	}

	principal := p.principal(session)
	if principal == "" {
		return "", nil
	}

	uniqueID, err := p.derive(idpEntityID, serviceProvider.EntityID, principal, 0)
	if err != nil {
		return "", err
	}

	return uniqueID + "@" + p.Scope, nil
}

// fallback returns Fallback, or DefaultNameIDProvider if there is none.
func (p PersistentNameIDProvider) fallback() NameIDProvider {
	if p.Fallback != nil {
		return p.Fallback
	}

	return DefaultNameIDProvider{}
}

// principal returns the key of the principal of session, or "" if it has none.
func (p PersistentNameIDProvider) principal(session *saml.Session) string {
	switch {
	case session == nil:
		return ""
	case p.Principal != nil:
		return p.Principal(session)
	case session.PrincipalKey != "":
		return session.PrincipalKey
	case session.SubjectID != "":
		return session.SubjectID
	default:
		return session.UserName
	}
}

// requestPrincipal returns the key of the principal of session for a persistent identifier that req asks for. The
// errors don't wrap ErrInvalidNameIDPolicy, which would fall back to another format: the request can be served,
// and the session or the configuration is incomplete.
func (p PersistentNameIDProvider) requestPrincipal(req NameIDRequest, session *saml.Session) (string, error) {
	if req.NameQualifier == "" || req.SPNameQualifier == "" {
		return "", errors.New("cannot issue a persistent NameID for a request without a NameQualifier and an SPNameQualifier")
	}

	principal := p.principal(session)
	if principal == "" {
		return "", errors.New("the session has no key of the principal to derive a persistent NameID from")
	}

	return principal, nil
}

// derive returns the identifier of the principal in the namespace of the identity provider nameQualifier and the
// service provider or affiliation spNameQualifier. Each field is preceded by its length, so that no two sets of
// fields are authenticated as the same bytes. The generation counts the identifiers that were terminated before
// this one, and is only a field when it is not zero, so the first is the same with and without a store.
//
// ASVS v5.0.0-11.4.1, v5.0.0-11.2.3: the identifier is an HMAC-SHA-256, an approved MAC, with a secret of at least 256
// bits, without which it is refused.
func (p PersistentNameIDProvider) derive(nameQualifier, spNameQualifier, principal string, generation uint32) (string, error) {
	if len(p.Secret) < minPersistentNameIDSecretLength {
		return "", fmt.Errorf("the Secret of the persistent NameID provider must be at least %d bytes", minPersistentNameIDSecretLength)
	}

	mac := hmac.New(sha256.New, p.Secret)

	var length [4]byte

	field := func(value []byte) {
		binary.BigEndian.PutUint32(length[:], uint32(len(value))) //nolint:gosec // The fields are far shorter than 4 GiB.
		mac.Write(length[:])
		mac.Write(value)
	}

	field([]byte(persistentNameIDLabel))
	field([]byte(nameQualifier))
	field([]byte(spNameQualifier))
	field([]byte(principal))

	if generation != 0 {
		field(binary.BigEndian.AppendUint32(nil, generation))
	}

	return strings.ToLower(persistentNameIDEncoding.EncodeToString(mac.Sum(nil))), nil
}

// persistentNameID returns a persistent NameID.
func persistentNameID(nameQualifier, spNameQualifier, value, spProvidedID string) *saml.NameID {
	return &saml.NameID{
		Format:          string(saml.PersistentNameIDFormat),
		NameQualifier:   nameQualifier,
		SPNameQualifier: spNameQualifier,
		SPProvidedID:    spProvidedID,
		Value:           value,
	}
}

// PersistentNameIDRecord is what a PersistentNameIDStore keeps of the persistent identifier of a principal. There
// is one for each NameQualifier, SPNameQualifier and Principal, which are its key.
type PersistentNameIDRecord struct {
	// NameQualifier is the entity ID of the identity provider.
	NameQualifier string

	// SPNameQualifier is the entity ID of the service provider or of the affiliation that the identifier is for.
	SPNameQualifier string

	// Principal is the key of the principal. See PersistentNameIDProvider.Principal.
	Principal string

	// Value is the identifier, which names no other principal in the namespace of the two qualifiers.
	Value string

	// Generation counts the identifiers of the principal in this namespace that were terminated before Value.
	Generation uint32

	// Terminated is whether a service provider ended the use of Value (SAMLCore §3.6.3). The record is kept
	// so that the identifier which replaces it is another.
	Terminated bool

	// Revision is incremented by the provider before each SavePersistentNameID, which stores the record only if it
	// replaces the previous revision, so that a change can't undo another which was made since the record was read.
	Revision uint64

	// SPProvidedIDs holds the alias that a service provider registered for the principal, by its entity ID
	// (SAMLCore §3.6.3). An identifier of an affiliation may have one for each member.
	SPProvidedIDs map[string]string
}

// PersistentNameIDStore keeps the persistent identifiers that a ManagedPersistentNameIDProvider issues. An
// identifier that doesn't exist is reported with an error that wraps [os.ErrNotExist].
//
// The provider reads a record, changes it and saves it without a lock, so the save is conditional on the Revision. When
// a login or a ManageNameIDRequest changed the record in between, the provider reads it again and repeats its change.
type PersistentNameIDStore interface {
	// GetPersistentNameID returns the record of the principal in the namespace of nameQualifier and
	// spNameQualifier, including one that is terminated.
	GetPersistentNameID(ctx context.Context, nameQualifier, spNameQualifier, principal string) (*PersistentNameIDRecord, error)

	// FindPersistentNameID returns the record whose Value is value in the namespace of nameQualifier and
	// spNameQualifier, including one that is terminated. A value that a record had before it was replaced is
	// not found. The comparison must be exact.
	FindPersistentNameID(ctx context.Context, nameQualifier, spNameQualifier, value string) (*PersistentNameIDRecord, error)

	// SavePersistentNameID stores the record under its NameQualifier, SPNameQualifier and Principal if, and only if,
	// the one stored there has Revision record.Revision-1, or none is stored and record.Revision is 1. Otherwise it
	// stores nothing and returns an error that wraps ErrPersistentNameIDConflict. The comparison and the store must be
	// atomic with respect to other calls for the same principal and namespace, such as with a conditional UPDATE and
	// an INSERT under a unique constraint. Every field must be kept, the Generation among them: without it an
	// identifier that was terminated could be issued again.
	SavePersistentNameID(ctx context.Context, record PersistentNameIDRecord) error
}

// ManagedPersistentNameIDProvider is a PersistentNameIDProvider which records the identifiers it issues in the
// PersistentNameIDStore of the identity provider, which is required. That lets it honour AllowCreate, serve name
// identifier management as a NameIDManagementProvider, and serve name identifier mapping as a NameIDMappingProvider.
//
// The first identifier of a principal for a service provider is the one that PersistentNameIDProvider derives, so
// the store can be added to a deployment without changing an identifier. An identifier that was issued before then
// is recorded when the principal next signs in, and can't be managed or mapped until it is. A record is made when
// the NameID of an assertion is resolved, which is before the response is sent.
//
// An identifier that is stored is issued as it is stored, so a change of Secret only changes the identifiers
// that are created after it, and the pairwise-id, which is always derived.
type ManagedPersistentNameIDProvider struct {
	PersistentNameIDProvider

	// IgnoreAllowCreate creates an identifier whether or not the NameIDPolicy of the request has AllowCreate
	// set, which SAMLCore §3.4.1.1 forbids. It is for service providers that expect a persistent identifier and
	// never send AllowCreate.
	IgnoreAllowCreate bool
}

// persistentNameIDStore returns the PersistentNameIDStore of the identity provider, or an error if it has none.
func persistentNameIDStore(ctx context.Context, idp *Provider) (PersistentNameIDStore, error) {
	if idp != nil && idp.Store != nil {
		if store := idp.Store.GetPersistentNameIDStore(ctx); store != nil {
			return store, nil
		}
	}

	return nil, errors.New("the storage of the identity provider has no PersistentNameIDStore")
}

// NameID implements NameIDProvider. A persistent NameID is the one that is stored for the principal, with the
// SPProvidedID that the service provider registered. If there is none, or it was terminated, one is created when
// req.AllowCreate is set, and the error wraps ErrInvalidNameIDPolicy otherwise (SAMLCore §3.4.1.1). Any other
// format is issued by Fallback.
func (p ManagedPersistentNameIDProvider) NameID(ctx context.Context, r *http.Request, req NameIDRequest, session *saml.Session) (*saml.NameID, error) {
	if req.Format != string(saml.PersistentNameIDFormat) {
		return p.fallback().NameID(ctx, r, req, session)
	}

	principal, err := p.requestPrincipal(req, session)
	if err != nil {
		return nil, err
	}

	serviceProvider := req.SPNameQualifier
	if req.ServiceProvider != nil {
		serviceProvider = req.ServiceProvider.EntityID
	}

	return p.issue(ctx, req.IDP, req.NameQualifier, req.SPNameQualifier, principal, serviceProvider, req.AllowCreate)
}

// LookupNameID returns the persistent NameID of the principal of session for the service provider or affiliation
// spNameQualifier, in the namespace of the identity provider nameQualifier, without creating or changing anything. It
// is the one stored in store, with the SPProvidedID that the service provider serviceProvider registered, and stored is
// true. serviceProvider is a member of the affiliation when spNameQualifier names one, as the alias is that of the
// member which set it; it defaults to spNameQualifier. When none is stored, or the one stored was terminated, it is the
// one that NameID would create, and stored is false.
//
// An identifier that is not stored is not established for the service provider (SAMLCore §3.4.1.1): NameID only
// issues it to a request whose NameIDPolicy has AllowCreate set, or when IgnoreAllowCreate is set. The lookup is
// for an application to show a principal its identifiers, and is never a reason to issue one. The identifier must
// not be shown to another provider or logged without controls (SAMLCore §8.3.7).
func (p ManagedPersistentNameIDProvider) LookupNameID(ctx context.Context, store PersistentNameIDStore, nameQualifier, spNameQualifier, serviceProvider string, session *saml.Session) (nameID *saml.NameID, stored bool, err error) {
	if store == nil {
		return nil, false, errors.New("cannot look up a persistent NameID without a PersistentNameIDStore")
	}

	if serviceProvider == "" {
		serviceProvider = spNameQualifier
	}

	principal, err := p.requestPrincipal(NameIDRequest{NameQualifier: nameQualifier, SPNameQualifier: spNameQualifier}, session)
	if err != nil {
		return nil, false, err
	}

	record, err := store.GetPersistentNameID(ctx, nameQualifier, spNameQualifier, principal)

	var generation uint32

	switch {
	case errors.Is(err, os.ErrNotExist) || (err == nil && record == nil):
	case err != nil:
		return nil, false, fmt.Errorf("cannot load the persistent NameID: %w", err)
	case !record.Terminated:
		return persistentNameID(nameQualifier, spNameQualifier, record.Value, record.SPProvidedIDs[serviceProvider]), true, nil
	default:
		// Errata E12: the identifier which replaces a terminated one is another.
		generation = record.Generation + 1
	}

	value, err := p.derive(nameQualifier, spNameQualifier, principal, generation)
	if err != nil {
		return nil, false, err
	}

	return persistentNameID(nameQualifier, spNameQualifier, value, ""), false, nil
}

// issue returns the persistent NameID of the principal in the namespace of nameQualifier and spNameQualifier for
// the service provider with the entity ID, creating it if there is none and it may be created.
func (p ManagedPersistentNameIDProvider) issue(ctx context.Context, idp *Provider, nameQualifier, spNameQualifier, principal, serviceProvider string, allowCreate bool) (*saml.NameID, error) {
	store, err := persistentNameIDStore(ctx, idp)
	if err != nil {
		return nil, err
	}

	var nameID *saml.NameID

	err = retryPersistentNameIDConflict(func() (err error) {
		nameID, err = p.tryIssue(ctx, store, nameQualifier, spNameQualifier, principal, serviceProvider, allowCreate)

		return err
	})

	return nameID, err
}

// tryIssue is issue, except that its error wraps ErrPersistentNameIDConflict if another request saved the record of the
// principal first.
func (p ManagedPersistentNameIDProvider) tryIssue(ctx context.Context, store PersistentNameIDStore, nameQualifier, spNameQualifier, principal, serviceProvider string, allowCreate bool) (*saml.NameID, error) {
	record, err := store.GetPersistentNameID(ctx, nameQualifier, spNameQualifier, principal)

	switch {
	case errors.Is(err, os.ErrNotExist):
		record = nil
	case err != nil:
		return nil, fmt.Errorf("cannot load the persistent NameID: %w", err)
	case record != nil && !record.Terminated:
		return persistentNameID(nameQualifier, spNameQualifier, record.Value, record.SPProvidedIDs[serviceProvider]), nil
	}

	if !allowCreate && !p.IgnoreAllowCreate {
		return nil, fmt.Errorf("%w: the principal has no persistent NameID and the request does not allow one to be created", saml.ErrInvalidNameIDPolicy)
	}

	created := PersistentNameIDRecord{NameQualifier: nameQualifier, SPNameQualifier: spNameQualifier, Principal: principal, Revision: 1}

	// Errata E12: a request after a Terminate is handled as if there had been no identifier, and the one that the
	// service provider no longer accepts is not issued to it again.
	if record != nil {
		created.Generation = record.Generation + 1
		created.Revision = record.Revision + 1
	}

	if created.Value, err = p.derive(nameQualifier, spNameQualifier, principal, created.Generation); err != nil {
		return nil, err
	}

	// ASVS v5.0.0-15.4.2: the save fails if another request changed the record since it was read, so that two can't
	// both create an identifier.
	if err = store.SavePersistentNameID(ctx, created); err != nil {
		return nil, fmt.Errorf("cannot save the persistent NameID: %w", err)
	}

	return persistentNameID(nameQualifier, spNameQualifier, created.Value, ""), nil
}

// find returns the record of the persistent identifier nameID, which serviceProvider sent, in the namespace of
// the identity provider nameQualifier. The SPNameQualifier of nameID is that of the record, and when it is
// omitted it is the service provider (SAMLCore §3.6.3). The error wraps ErrUnknownPrincipal unless the identifier
// was issued and is still used. The store is asked before anything else is decided, so that every identifier
// which names nobody takes as long as one that was never issued.
func (p ManagedPersistentNameIDProvider) find(ctx context.Context, store PersistentNameIDStore, nameQualifier, serviceProvider string, nameID *saml.NameID) (*PersistentNameIDRecord, error) {
	if nameID == nil {
		return nil, fmt.Errorf("%w: the request has no NameID", saml.ErrUnknownPrincipal)
	}

	spNameQualifier := nameID.SPNameQualifier
	if spNameQualifier == "" {
		spNameQualifier = serviceProvider
	}

	// ASVS v5.0.0-8.2.2: an identifier is only looked up among those of the service provider that sent it, or of the
	// affiliation that it was found to be a member of.
	record, err := store.FindPersistentNameID(ctx, nameQualifier, spNameQualifier, nameID.Value)

	switch {
	case errors.Is(err, os.ErrNotExist) || (err == nil && record == nil):
		return nil, fmt.Errorf("%w: the NameID was not issued", saml.ErrUnknownPrincipal)
	case err != nil:
		return nil, fmt.Errorf("cannot find the persistent NameID: %w", err)
	case nameID.Format != string(saml.PersistentNameIDFormat) && !samlcore.IsUnspecifiedNameIDFormat(nameID.Format):
		return nil, fmt.Errorf("%w: the NameID is not of the persistent format", saml.ErrUnknownPrincipal)
	case nameID.NameQualifier != "" && nameID.NameQualifier != nameQualifier:
		return nil, fmt.Errorf("%w: the NameID has the NameQualifier of another identity provider", saml.ErrUnknownPrincipal)
	case record.Terminated:
		return nil, fmt.Errorf("%w: the NameID was terminated", saml.ErrUnknownPrincipal)
	}

	return record, nil
}

// SetSPProvidedID implements NameIDManagementProvider. The alias is that of the service provider which sent the
// request, also for an identifier of an affiliation.
func (p ManagedPersistentNameIDProvider) SetSPProvidedID(ctx context.Context, _ *http.Request, req *ManageNameIDRequest, spProvidedID string) error {
	serviceProvider := req.serviceProviderMetadata.EntityID

	return p.change(ctx, req, func(record *PersistentNameIDRecord) {
		if record.SPProvidedIDs == nil {
			record.SPProvidedIDs = map[string]string{}
		}

		record.SPProvidedIDs[serviceProvider] = spProvidedID
	})
}

// change makes a change to the record of the identifier that req names, whose SPProvidedIDs it may modify, and saves
// it. It is made again to a fresh record if another request changed the record first, unless that request terminated
// the identifier, when the error wraps ErrUnknownPrincipal.
func (p ManagedPersistentNameIDProvider) change(ctx context.Context, req *ManageNameIDRequest, change func(record *PersistentNameIDRecord)) error {
	store, err := persistentNameIDStore(ctx, req.IDP)
	if err != nil {
		return err
	}

	return retryPersistentNameIDConflict(func() error {
		record, err := p.find(ctx, store, req.IDP.entityID(ctx), req.serviceProviderMetadata.EntityID, req.Request.NameID)
		if err != nil {
			return err
		}

		// The record may be shared with the store.
		changed := *record
		changed.SPProvidedIDs = maps.Clone(record.SPProvidedIDs)

		change(&changed)

		changed.Revision++

		// ASVS v5.0.0-15.4.2: the save fails if another request changed the record since it was read, so that neither
		// change undoes the other.
		if err = store.SavePersistentNameID(ctx, changed); err != nil {
			return fmt.Errorf("cannot save the persistent NameID: %w", err)
		}

		return nil
	})
}

// retryPersistentNameIDConflict calls attempt until its error doesn't wrap ErrPersistentNameIDConflict, at most
// maxPersistentNameIDAttempts times, and returns its last error.
//
// ASVS v5.0.0-15.4.3: a change that conflicts is tried again a limited number of times, so no request retries
// endlessly.
func retryPersistentNameIDConflict(attempt func() error) error {
	var err error

	for range maxPersistentNameIDAttempts {
		if err = attempt(); !errors.Is(err, saml.ErrPersistentNameIDConflict) {
			return err
		}
	}

	return err
}

// SPProvidedID implements NameIDManagementProvider. An identifier without a NameQualifier has no alias, as the
// namespace of its record is not known.
func (p ManagedPersistentNameIDProvider) SPProvidedID(ctx context.Context, _ *http.Request, idp *Provider, serviceProviderEntityID string, nameID *saml.NameID) (string, error) {
	if nameID == nil || nameID.NameQualifier == "" {
		return "", nil
	}

	store, err := persistentNameIDStore(ctx, idp)
	if err != nil {
		return "", err
	}

	record, err := p.find(ctx, store, nameID.NameQualifier, serviceProviderEntityID, nameID)
	if err != nil {
		return "", err
	}

	return record.SPProvidedIDs[serviceProviderEntityID], nil
}

// TerminateNameID implements NameIDManagementProvider. The identifier of the service provider is marked as
// terminated and its alias is deleted, and the next one that is created for the principal is another. For an
// identifier of an affiliation only the alias of the service provider which sent the request is deleted: the
// identifier is that of every member, and one of them doesn't decide what the others are sent.
func (p ManagedPersistentNameIDProvider) TerminateNameID(ctx context.Context, _ *http.Request, req *ManageNameIDRequest) error {
	serviceProvider := req.serviceProviderMetadata.EntityID

	return p.change(ctx, req, func(record *PersistentNameIDRecord) {
		if record.SPNameQualifier == serviceProvider {
			record.Terminated, record.SPProvidedIDs = true, nil
		} else {
			delete(record.SPProvidedIDs, serviceProvider)
		}
	})
}

// MapNameID implements NameIDMappingProvider. The identifier of the request must be a persistent one that this
// provider recorded for the requester, or for an affiliation it is a member of, as no other is stored. The
// identifier that is returned is the persistent one of the principal for the target, which is created if there is
// none and req.AllowCreate is set. Another format than persistent can't be supplied, as there is no session to
// take it from.
func (p ManagedPersistentNameIDProvider) MapNameID(ctx context.Context, _ *http.Request, req *NameIDMappingRequest) (*saml.NameID, error) {
	store, err := persistentNameIDStore(ctx, req.IDP)
	if err != nil {
		return nil, err
	}

	nameQualifier := req.IDP.entityID(ctx)

	record, err := p.find(ctx, store, nameQualifier, req.serviceProviderMetadata.EntityID, req.Request.NameID)

	if req.Format != "" && req.Format != string(saml.PersistentNameIDFormat) {
		return nil, fmt.Errorf("%w: only a persistent NameID can be mapped to", saml.ErrInvalidNameIDPolicy)
	}

	if err != nil {
		return nil, err
	}

	target := req.TargetMetadata.EntityID

	return p.issue(ctx, req.IDP, nameQualifier, target, record.Principal, target, req.AllowCreate)
}

// MemoryPersistentNameIDStore is a PersistentNameIDStore that keeps the identifiers in memory, for tests and
// examples: they are lost when the process ends, and with them every SPProvidedID and termination. The zero value
// is ready to use.
type MemoryPersistentNameIDStore struct {
	// ASVS v5.0.0-15.4.1: every access to the records holds the lock.
	mu      sync.Mutex
	records map[[3]string]PersistentNameIDRecord
}

// GetPersistentNameID implements PersistentNameIDStore.
func (s *MemoryPersistentNameIDStore) GetPersistentNameID(_ context.Context, nameQualifier, spNameQualifier, principal string) (*PersistentNameIDRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	record, ok := s.records[[3]string{nameQualifier, spNameQualifier, principal}]
	if !ok {
		return nil, os.ErrNotExist
	}

	record.SPProvidedIDs = maps.Clone(record.SPProvidedIDs)

	return &record, nil
}

// FindPersistentNameID implements PersistentNameIDStore.
func (s *MemoryPersistentNameIDStore) FindPersistentNameID(_ context.Context, nameQualifier, spNameQualifier, value string) (*PersistentNameIDRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, record := range s.records {
		if key[0] == nameQualifier && key[1] == spNameQualifier && record.Value == value {
			record.SPProvidedIDs = maps.Clone(record.SPProvidedIDs)

			return &record, nil
		}
	}

	return nil, os.ErrNotExist
}

// SavePersistentNameID implements PersistentNameIDStore.
//
// ASVS v5.0.0-15.4.2: the revision is checked and the record stored under one lock.
func (s *MemoryPersistentNameIDStore) SavePersistentNameID(_ context.Context, record PersistentNameIDRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := [3]string{record.NameQualifier, record.SPNameQualifier, record.Principal}

	// A record that isn't stored has Revision 0.
	if record.Revision != s.records[key].Revision+1 {
		return saml.ErrPersistentNameIDConflict
	}

	if s.records == nil {
		s.records = map[[3]string]PersistentNameIDRecord{}
	}

	record.SPProvidedIDs = maps.Clone(record.SPProvidedIDs)
	s.records[key] = record

	return nil
}

// Len returns the number of records, including those that are terminated.
func (s *MemoryPersistentNameIDStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.records)
}
