// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
)

// ServiceProviderMetadataQueryOptions are the settings of a ServiceProviderMetadataQuery.
type ServiceProviderMetadataQueryOptions struct {
	// URL is the base URL of the responder, which ends with a slash and has no query or fragment
	// (draft-young-md-query §2.7). The metadata of an entity is at entities/ and its percent-encoded entity ID below
	// it.
	URL string

	// Verifier, AllowUnsigned, MaxValidity and AllowMissingValidUntil are those of a MetadataSource, and apply to the
	// metadata of each service provider. Without a Verifier the URL must be https, and so must every URL that it
	// redirects to.
	//
	// ASVS v5.0.0-9.1.3: keys that validate tokens must come from trusted sources; the answers must have a Verifier, or
	// AllowUnsigned must be set, which needs https.
	Verifier               *saml.MetadataVerifier
	AllowUnsigned          bool
	MaxValidity            time.Duration
	AllowMissingValidUntil bool

	// Filter, when it isn't nil, is called for the metadata of each service provider that is loaded, and one that it
	// returns false for is not served. It is called at any time, also concurrently.
	Filter func(metadata *saml.EntityDescriptor) bool

	// HTTPClient makes the requests. If it is nil, a client with no settings of its own is used.
	//
	// DEFAULT MISS ASVS v5.0.0-15.3.2: calls to external URLs must not follow redirects unless intended; the default
	// client follows them. Set a client whose CheckRedirect refuses.
	HTTPClient *http.Client

	// Clock gives the time. If it is nil, it is that of the system. See ServiceProviderMetadataResolverOptions.
	Clock saml.MetadataClock

	// Observer is told of each request that fails, as an EventMetadataRefresh, but not of a service provider that the
	// responder doesn't know. If it is nil the failure is logged with [slog.Default].
	Observer saml.Observer

	// MinRefreshInterval, MaxRefreshInterval and RefreshJitter decide when the metadata of a service provider that was
	// loaded is asked for again, as for a ServiceProviderMetadataResolver and with the same defaults.
	MinRefreshInterval time.Duration
	MaxRefreshInterval time.Duration
	RefreshJitter      float64

	// RetryInterval is the time until a service provider is asked for again after it was not found or the request
	// failed. Zero means DefaultMetadataQueryRetryInterval.
	//
	// ASVS v5.0.0-2.4.1: excessive calls that use up a resource must be prevented; an entity that failed is not asked
	// for again before this has passed.
	RetryInterval time.Duration

	// FetchTimeout is the time the responder has to answer in full, including the time that the request waits for
	// others because of MaxRequests. Zero means DefaultMetadataQueryFetchTimeout.
	//
	// ASVS v5.0.0-13.2.6: a connection to another service must have the documented timeout.
	FetchTimeout time.Duration

	// MaxSize is the size in bytes of the largest answer that is read. Zero means DefaultMetadataQueryMaxSize.
	//
	// ASVS v5.0.0-15.2.2: functionality that is demanding of resources must be limited; a larger answer is refused.
	MaxSize int64

	// MaxEntities is the number of service providers whose metadata is kept, and the number of entity IDs without any
	// that are remembered. The one used longest ago is forgotten first. Zero means DefaultMetadataQueryMaxEntities.
	//
	// ASVS v5.0.0-15.2.2: functionality that is demanding of resources must be limited; the memory for entities is
	// bounded by this.
	MaxEntities int

	// MaxRequests is the number of requests that are made at the same time. Zero means DefaultMetadataQueryMaxRequests.
	//
	// ASVS v5.0.0-13.1.2, v5.0.0-13.2.6: the limit of concurrent connections to a service must be documented and kept;
	// further requests wait until FetchTimeout and then fail.
	MaxRequests int

	// MaxClockSkew is that of ServiceProviderMetadataResolverOptions.
	MaxClockSkew time.Duration
}

// ServiceProviderMetadataQuery is a ServiceProviderProvider which asks a responder of the Metadata Query Protocol for
// the metadata of a service provider when it is first needed, so that an identity provider in a large federation
// doesn't load the metadata of all of it (draft-young-md-query and its SAML profile draft-young-md-query-saml).
//
// The metadata is verified, and is refused if it doesn't expire or expires too late, as that of a
// ServiceProviderMetadataResolver is. It is kept, and is asked for again by the first lookup after its cacheDuration,
// which waits for the answer. If that fails, what was loaded before is served until MaxClockSkew after its validUntil.
// If the responder answers that it doesn't know the entity any more, it isn't served any more.
//
// The entity ID of a lookup is usually the Issuer of a message that isn't verified yet, as it can't be without the
// metadata, so anyone can cause a request to the responder. The requests for one entity ID are at least RetryInterval
// apart, MaxRequests limits those at the same time, and entity IDs that don't exist never displace metadata that is
// kept.
//
// It is safe for concurrent use, and has nothing to close.
type ServiceProviderMetadataQuery struct {
	// resolver has the settings, and loads the metadata of each entity as it does that of a source.
	resolver *samlcore.MetadataLoader

	source      saml.MetadataSource
	filter      func(metadata *saml.EntityDescriptor) bool
	base        string
	retry       time.Duration
	maxEntities int
	requests    chan struct{}

	// mu guards what follows, and the fields of every entry. It is never held during a request.
	//
	// ASVS v5.0.0-15.4.1: shared objects must be accessed safely by concurrent code; every access of the entries holds
	// the lock.
	mu      sync.Mutex
	entries map[string]*metadataQueryEntry

	// found and missing are the entries that have metadata and that have none, the one used last in front.
	found   *list.List
	missing *list.List
}

// metadataQueryEntry is an entity ID that was looked up.
type metadataQueryEntry struct {
	entityID string
	source   *samlcore.MetadataLoaderSource

	// list is the list that element is in.
	list    *list.List
	element *list.Element

	// pending is closed when the request that is being made has ended, and is nil if none is.
	pending chan struct{}

	// next is when the entity is asked for again.
	next time.Time

	// metadata is what is served, with the validUntil of the document that it was in. If it is nil, err is why.
	metadata   *saml.EntityDescriptor
	validUntil time.Time
	err        error
}

// NewServiceProviderMetadataQuery returns a ServiceProviderMetadataQuery, or an error if opts can't be used. It
// doesn't make a request.
func NewServiceProviderMetadataQuery(opts ServiceProviderMetadataQueryOptions) (*ServiceProviderMetadataQuery, error) {
	if err := checkMetadataQueryURL(opts.URL); err != nil {
		return nil, err
	}

	if opts.RetryInterval < 0 || opts.MaxEntities < 0 || opts.MaxRequests < 0 {
		return nil, errors.New("RetryInterval, MaxEntities and MaxRequests must not be negative")
	}

	if opts.FetchTimeout == 0 {
		opts.FetchTimeout = saml.DefaultMetadataQueryFetchTimeout
	}

	if opts.MaxSize == 0 {
		opts.MaxSize = saml.DefaultMetadataQueryMaxSize
	}

	if opts.RetryInterval == 0 {
		opts.RetryInterval = saml.DefaultMetadataQueryRetryInterval
	}

	if opts.MaxEntities == 0 {
		opts.MaxEntities = saml.DefaultMetadataQueryMaxEntities
	}

	if opts.MaxRequests == 0 {
		opts.MaxRequests = saml.DefaultMetadataQueryMaxRequests
	}

	resolver, err := samlcore.NewMetadataLoader(samlcore.MetadataLoaderOptions{
		Sources: []saml.MetadataSource{{
			URL:                    opts.URL,
			Verifier:               opts.Verifier,
			AllowUnsigned:          opts.AllowUnsigned,
			MaxValidity:            opts.MaxValidity,
			AllowMissingValidUntil: opts.AllowMissingValidUntil,
		}},
		HTTPClient:         opts.HTTPClient,
		Clock:              opts.Clock,
		Observer:           opts.Observer,
		MinRefreshInterval: opts.MinRefreshInterval,
		MaxRefreshInterval: opts.MaxRefreshInterval,
		RefreshJitter:      opts.RefreshJitter,
		FetchTimeout:       opts.FetchTimeout,
		MaxSize:            opts.MaxSize,
		MaxClockSkew:       opts.MaxClockSkew,
	})
	if err != nil {
		return nil, err
	}

	resolver.Accept = metadataQueryAccept

	if opts.Verifier == nil {
		resolver.Client = samlcore.HttpsOnlyClient(resolver.Client)
	}

	return &ServiceProviderMetadataQuery{
		resolver:    resolver,
		source:      resolver.Sources[0].MetadataSource,
		filter:      opts.Filter,
		base:        opts.URL,
		retry:       opts.RetryInterval,
		maxEntities: opts.MaxEntities,
		requests:    make(chan struct{}, opts.MaxRequests),
		entries:     make(map[string]*metadataQueryEntry),
		found:       list.New(),
		missing:     list.New(),
	}, nil
}

// checkMetadataQueryURL returns an error unless location can be a base URL (draft-young-md-query §2.7). That it is http
// or https is checked with the rest of the source.
func checkMetadataQueryURL(location string) error {
	base, err := url.Parse(location)
	if err != nil {
		return errors.New("the URL of the metadata query responder is not a URL")
	}

	if !strings.HasSuffix(base.Path, "/") || base.RawQuery != "" || base.ForceQuery || strings.Contains(location, "#") {
		return fmt.Errorf("the URL of the metadata query responder %s must end with a slash and have no query or fragment", base.Redacted())
	}

	return nil
}

// entityURL returns the URL of the metadata of the entity. The entity ID is percent-encoded as a single segment of a
// path, in which a slash is %2F, a space is %20 and a plus is itself (draft-young-md-query §3.2.1).
//
// ASVS v5.0.0-1.2.2, v5.0.0-1.3.6: untrusted data in a URL must be encoded and must not choose the target; the entity
// ID is escaped as one segment below the configured URL.
func (q *ServiceProviderMetadataQuery) entityURL(entityID string) string {
	return q.base + "entities/" + url.PathEscape(entityID)
}

// GetServiceProvider returns the metadata of the service provider. It is [os.ErrNotExist] if the responder doesn't know
// it, and another error if the metadata can't be loaded or can't be used. The metadata is shared with every other
// caller and must not be changed. If ctx is cancelled, this returns, and the request to the responder goes on for the
// others that wait for it.
func (q *ServiceProviderMetadataQuery) GetServiceProvider(ctx context.Context, serviceProviderID string) (saml.RegisteredServiceProvider, error) {
	// A segment that is one or two dots is removed from a path, also if it is percent-encoded.
	//
	// ASVS v5.0.0-2.2.1: input must be validated; an entity ID that is empty, too long or a dot segment is not asked
	// for.
	if serviceProviderID == "" || serviceProviderID == "." || serviceProviderID == ".." ||
		utf8.RuneCountInString(serviceProviderID) > maxServiceProviderIDLength {
		return nil, os.ErrNotExist
	}

	entry, pending := q.lookup(ctx, serviceProviderID)
	if pending != nil {
		select {
		case <-pending:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	if entry.metadata == nil {
		return nil, entry.err
	}

	return entry.metadata, nil
}

// lookup returns the entry of the entity, and what is closed when its request has ended if it is due to be asked for,
// for which it begins a request unless there is one already.
func (q *ServiceProviderMetadataQuery) lookup(ctx context.Context, entityID string) (*metadataQueryEntry, <-chan struct{}) {
	now := q.resolver.Clock.Now()

	q.mu.Lock()
	defer q.mu.Unlock()

	entry, ok := q.entries[entityID]
	if !ok {
		source := q.source
		source.URL = q.entityURL(entityID)
		source.Filter = func(metadata *saml.EntityDescriptor) bool { return metadata.EntityID == entityID }

		entry = &metadataQueryEntry{
			entityID: entityID,
			source:   &samlcore.MetadataLoaderSource{MetadataSource: source, Name: redactedURL(source.URL), Skew: q.resolver.Skew},
		}
		q.entries[entityID] = entry
	}

	q.use(entry)

	if entry.pending == nil {
		if now.Before(entry.next) && !q.expired(entry, now) {
			return entry, nil
		}

		entry.pending = make(chan struct{})

		// The request isn't cancelled with that of the caller, as others may come to wait for it. It ends by itself
		// after the timeout.
		go q.load(context.WithoutCancel(ctx), entry)
	}

	return entry, entry.pending
}

// expired reports whether the entry has metadata that has expired.
func (q *ServiceProviderMetadataQuery) expired(entry *metadataQueryEntry, now time.Time) bool {
	return entry.metadata != nil && q.resolver.Skew.ExpiredAt(entry.validUntil, now)
}

// use moves the entry to the front of the list it belongs in, and forgets the last one of that list if there are too
// many.
func (q *ServiceProviderMetadataQuery) use(entry *metadataQueryEntry) {
	if entry.list != nil {
		entry.list.Remove(entry.element)
	}

	entry.list = q.missing
	if entry.metadata != nil {
		entry.list = q.found
	}

	entry.element = entry.list.PushFront(entry)

	if entry.list.Len() > q.maxEntities {
		last := entry.list.Remove(entry.list.Back()).(*metadataQueryEntry) //nolint:forcetypeassert // The lists hold nothing else.
		last.list = nil

		// One that is being asked for stays, so that another caller waits for the same request. It is back in a list
		// when that ends.
		if last.pending == nil {
			delete(q.entries, last.entityID)
		}
	}
}

// request asks for the entity as an operation. A responder that doesn't know the entity has not failed.
func (q *ServiceProviderMetadataQuery) request(ctx context.Context, entry *metadataQueryEntry) (*saml.EntityDescriptor, error) {
	var (
		metadata *saml.EntityDescriptor
		err      error
	)

	// The source is the responder, and not the URL of the entity, which anyone can choose.
	//
	// ASVS v5.0.0-16.2.5: credentials must not be logged; a password in the URL is redacted.
	responder := redactedURL(q.base)

	_ = samlcore.Operate(ctx, q.resolver.Observer, saml.Operation{Kind: saml.EventMetadataRefresh, MetadataSource: responder}, func(ctx context.Context) error {
		if metadata, err = q.fetch(ctx, entry); err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}

		event := samlcore.RequestState{ServiceProvider: entry.entityID}.Event(saml.EventMetadataRefresh,
			saml.ErrServerError.WithStatusMessage("the metadata of a service provider could not be loaded").WithDebugError(err))
		event.MetadataSource = responder

		samlcore.Observe(ctx, q.resolver.Observer, q.resolver.Clock, event)

		return err
	})

	return metadata, err
}

// load asks for the entity, and then lets those go on that wait for it.
func (q *ServiceProviderMetadataQuery) load(ctx context.Context, entry *metadataQueryEntry) {
	metadata, err := q.request(ctx, entry)

	now := q.resolver.Clock.Now()

	q.mu.Lock()
	defer q.mu.Unlock()

	entry.next, entry.err = now.Add(q.retry), err

	switch {
	case err == nil:
		entry.next = entry.source.NextRefresh
		entry.metadata, entry.validUntil = metadata, entry.source.Snapshot.Load().ValidUntil
	case errors.Is(err, os.ErrNotExist) || q.expired(entry, now):
		// ASVS v5.0.0-16.5.2: the application must keep working when an external resource fails; metadata that has not
		// expired is kept.
		// Otherwise what was loaded before is still served.
		entry.metadata = nil
	}

	close(entry.pending)
	entry.pending = nil

	q.use(entry)
}

// fetch asks for the entity and returns its metadata. The error is [os.ErrNotExist] if the responder doesn't know the
// entity, or the filter refuses it. Unless it succeeds the next request is not conditional on what this one returned.
func (q *ServiceProviderMetadataQuery) fetch(ctx context.Context, entry *metadataQueryEntry) (*saml.EntityDescriptor, error) {
	ctx, cancel := context.WithTimeout(ctx, entry.source.FetchTimeout)
	defer cancel()

	select {
	case q.requests <- struct{}{}:
		defer func() { <-q.requests }()
	case <-ctx.Done():
		return nil, fmt.Errorf("metadata of %q: too many requests are being made: %w", entry.entityID, ctx.Err())
	}

	source := entry.source

	err := q.resolver.RefreshSource(ctx, source)
	if errors.Is(err, samlcore.ErrMetadataNotFound) {
		source.Snapshot.Store(nil)

		return nil, os.ErrNotExist
	} else if err != nil {
		return nil, err
	}

	// The answer may be any document that the verifier trusts. One that is about another entity must not be taken for
	// this one, and the drafts leave it to the requester to check.
	//
	// ASVS v5.0.0-9.1.3: keys that validate a token must be those of its issuer; an answer about another entity is
	// refused.
	metadata, ok := source.Snapshot.Load().Entities[entry.entityID]
	if !ok {
		source.Snapshot.Store(nil)

		return nil, fmt.Errorf("metadata source %s: the answer has no metadata of %q", source.Name, entry.entityID)
	}

	if q.filter != nil && !q.filter(metadata) {
		source.Snapshot.Store(nil)

		return nil, os.ErrNotExist
	}

	return metadata, nil
}

// redactedURL returns location without the password in it, if there is one.
func redactedURL(location string) string {
	parsed, err := url.Parse(location)
	if err != nil {
		return "with an invalid URL"
	}

	return parsed.Redacted()
}

var (
	_ ServiceProviderProvider = (*ServiceProviderMetadataQuery)(nil)
)
