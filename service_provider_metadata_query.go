package saml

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
)

// The defaults of a ServiceProviderMetadataQuery, where they differ from those of a ServiceProviderMetadataResolver.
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

// metadataQueryAccept is the media type that the SAML profile of the Metadata Query Protocol §2.1 has a request ask for.
const metadataQueryAccept = "application/samlmetadata+xml"

// maxServiceProviderIDLength is the longest entity identifier that SAMLCore §8.3.6 allows, in characters. A service
// provider isn't held to the shorter one of SAML2Int, as maxEntityIDLength is for this identity provider.
const maxServiceProviderIDLength = 1024

// ServiceProviderMetadataQueryOptions are the settings of a ServiceProviderMetadataQuery.
type ServiceProviderMetadataQueryOptions struct {
	// URL is the base URL of the responder, which ends with a slash and has no query or fragment
	// (draft-young-md-query §2.7). The metadata of an entity is at entities/ and its percent-encoded entity ID below
	// it.
	URL string

	// Verifier, AllowUnsigned, MaxValidity and AllowMissingValidUntil are those of a MetadataSource, and apply to the
	// metadata of each service provider. Without a Verifier the URL must be https, and so must every URL that it
	// redirects to.
	Verifier               *MetadataVerifier
	AllowUnsigned          bool
	MaxValidity            time.Duration
	AllowMissingValidUntil bool

	// Filter, when it isn't nil, is called for the metadata of each service provider that is loaded, and one that it
	// returns false for is not served. It is called at any time, also concurrently.
	Filter func(metadata *EntityDescriptor) bool

	// HTTPClient makes the requests. If it is nil, a client with no settings of its own is used.
	HTTPClient *http.Client

	// Clock gives the time. If it is nil, it is that of the system. See ServiceProviderMetadataResolverOptions.
	Clock MetadataClock

	// Observer is told of each request that fails, as an EventMetadataRefresh, but not of a service provider that the
	// responder doesn't know. If it is nil the failure is logged with [slog.Default].
	Observer Observer

	// MinRefreshInterval, MaxRefreshInterval and RefreshJitter decide when the metadata of a service provider that was
	// loaded is asked for again, as for a ServiceProviderMetadataResolver and with the same defaults.
	MinRefreshInterval time.Duration
	MaxRefreshInterval time.Duration
	RefreshJitter      float64

	// RetryInterval is the time until a service provider is asked for again after it was not found or the request
	// failed. Zero means DefaultMetadataQueryRetryInterval.
	RetryInterval time.Duration

	// FetchTimeout is the time the responder has to answer in full, including the time that the request waits for
	// others because of MaxRequests. Zero means DefaultMetadataQueryFetchTimeout.
	FetchTimeout time.Duration

	// MaxSize is the size in bytes of the largest answer that is read. Zero means DefaultMetadataQueryMaxSize.
	MaxSize int64

	// MaxEntities is the number of service providers whose metadata is kept, and the number of entity IDs without any
	// that are remembered. The one used longest ago is forgotten first. Zero means DefaultMetadataQueryMaxEntities.
	MaxEntities int

	// MaxRequests is the number of requests that are made at the same time. Zero means DefaultMetadataQueryMaxRequests.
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
	resolver *ServiceProviderMetadataResolver

	source      MetadataSource
	filter      func(metadata *EntityDescriptor) bool
	base        string
	retry       time.Duration
	maxEntities int
	requests    chan struct{}

	// mu guards what follows, and the fields of every entry. It is never held during a request.
	mu      sync.Mutex
	entries map[string]*metadataQueryEntry

	// found and missing are the entries that have metadata and that have none, the one used last in front.
	found   *list.List
	missing *list.List
}

// metadataQueryEntry is an entity ID that was looked up.
type metadataQueryEntry struct {
	entityID string
	source   *metadataSource

	// list is the list that element is in.
	list    *list.List
	element *list.Element

	// pending is closed when the request that is being made has ended, and is nil if none is.
	pending chan struct{}

	// next is when the entity is asked for again.
	next time.Time

	// metadata is what is served, with the validUntil of the document that it was in. If it is nil, err is why.
	metadata   *EntityDescriptor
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
		opts.FetchTimeout = DefaultMetadataQueryFetchTimeout
	}

	if opts.MaxSize == 0 {
		opts.MaxSize = DefaultMetadataQueryMaxSize
	}

	if opts.RetryInterval == 0 {
		opts.RetryInterval = DefaultMetadataQueryRetryInterval
	}

	if opts.MaxEntities == 0 {
		opts.MaxEntities = DefaultMetadataQueryMaxEntities
	}

	if opts.MaxRequests == 0 {
		opts.MaxRequests = DefaultMetadataQueryMaxRequests
	}

	resolver, err := NewServiceProviderMetadataResolver(ServiceProviderMetadataResolverOptions{
		Sources: []MetadataSource{{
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

	resolver.accept = metadataQueryAccept

	if opts.Verifier == nil {
		resolver.client = httpsOnlyClient(resolver.client)
	}

	return &ServiceProviderMetadataQuery{
		resolver:    resolver,
		source:      resolver.sources[0].MetadataSource,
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

// httpsOnlyClient returns client, which refuses to be redirected to a URL that isn't https. Without a signature the
// certificate of the server is all that authenticates the metadata.
func httpsOnlyClient(client *http.Client) *http.Client {
	out := *client

	out.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("redirected to a URL that is not https, and the metadata is not signed")
		}

		if client.CheckRedirect != nil {
			return client.CheckRedirect(req, via)
		}

		// This is the limit of a client that has no CheckRedirect.
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}

		return nil
	}

	return &out
}

// entityURL returns the URL of the metadata of the entity. The entity ID is percent-encoded as a single segment of a
// path, in which a slash is %2F, a space is %20 and a plus is itself (draft-young-md-query §3.2.1).
func (q *ServiceProviderMetadataQuery) entityURL(entityID string) string {
	return q.base + "entities/" + url.PathEscape(entityID)
}

// GetServiceProvider returns the metadata of the service provider. It is [os.ErrNotExist] if the responder doesn't know
// it, and another error if the metadata can't be loaded or can't be used. The metadata is shared with every other caller
// and must not be changed. If r is cancelled, this returns, and the request to the responder goes on for the others that
// wait for it.
func (q *ServiceProviderMetadataQuery) GetServiceProvider(r *http.Request, serviceProviderID string) (*EntityDescriptor, error) {
	// A segment that is one or two dots is removed from a path, also if it is percent-encoded.
	if serviceProviderID == "" || serviceProviderID == "." || serviceProviderID == ".." ||
		utf8.RuneCountInString(serviceProviderID) > maxServiceProviderIDLength {
		return nil, os.ErrNotExist
	}

	ctx := requestContext(r)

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

// lookup returns the entry of the entity, and what is closed when its request has ended if it is due to be asked for, for
// which it begins a request unless there is one already.
func (q *ServiceProviderMetadataQuery) lookup(ctx context.Context, entityID string) (*metadataQueryEntry, <-chan struct{}) {
	now := q.resolver.clock.Now()

	q.mu.Lock()
	defer q.mu.Unlock()

	entry, ok := q.entries[entityID]
	if !ok {
		source := q.source
		source.URL = q.entityURL(entityID)
		source.Filter = func(metadata *EntityDescriptor) bool { return metadata.EntityID == entityID }

		entry = &metadataQueryEntry{
			entityID: entityID,
			source:   &metadataSource{MetadataSource: source, name: redactedURL(source.URL), skew: q.resolver.skew},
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
	return entry.metadata != nil && q.resolver.skew.expiredAt(entry.validUntil, now)
}

// use moves the entry to the front of the list it belongs in, and forgets the last one of that list if there are too many.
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

// load asks for the entity, and then lets those go on that wait for it.
func (q *ServiceProviderMetadataQuery) load(ctx context.Context, entry *metadataQueryEntry) {
	metadata, err := q.fetch(ctx, entry)

	if err != nil && !errors.Is(err, os.ErrNotExist) {
		observe(ctx, q.resolver.observer, q.resolver.clock, requestState{}.event(EventMetadataRefresh,
			ErrServerError.WithStatusMessage("the metadata of a service provider could not be loaded").WithDebugError(err)))
	}

	now := q.resolver.clock.Now()

	q.mu.Lock()
	defer q.mu.Unlock()

	entry.next, entry.err = now.Add(q.retry), err

	switch {
	case err == nil:
		entry.next = entry.source.nextRefresh
		entry.metadata, entry.validUntil = metadata, entry.source.snapshot.Load().validUntil
	case errors.Is(err, os.ErrNotExist) || q.expired(entry, now):
		// Otherwise what was loaded before is still served.
		entry.metadata = nil
	}

	close(entry.pending)
	entry.pending = nil

	q.use(entry)
}

// fetch asks for the entity and returns its metadata. The error is [os.ErrNotExist] if the responder doesn't know the
// entity, or the filter refuses it. Unless it succeeds the next request is not conditional on what this one returned.
func (q *ServiceProviderMetadataQuery) fetch(ctx context.Context, entry *metadataQueryEntry) (*EntityDescriptor, error) {
	ctx, cancel := context.WithTimeout(ctx, q.resolver.timeout)
	defer cancel()

	select {
	case q.requests <- struct{}{}:
		defer func() { <-q.requests }()
	case <-ctx.Done():
		return nil, fmt.Errorf("metadata of %q: too many requests are being made: %w", entry.entityID, ctx.Err())
	}

	source := entry.source

	err := q.resolver.refresh(ctx, source)
	if errors.Is(err, errMetadataNotFound) {
		source.snapshot.Store(nil)

		return nil, os.ErrNotExist
	} else if err != nil {
		return nil, err
	}

	// The answer may be any document that the verifier trusts. One that is about another entity must not be taken for
	// this one, and the drafts leave it to the requester to check.
	metadata, ok := source.snapshot.Load().entities[entry.entityID]
	if !ok {
		source.snapshot.Store(nil)

		return nil, fmt.Errorf("metadata source %s: the answer has no metadata of %q", source.name, entry.entityID)
	}

	if q.filter != nil && !q.filter(metadata) {
		source.snapshot.Store(nil)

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
