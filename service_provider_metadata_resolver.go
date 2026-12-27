// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"time"
)

// MetadataSource is where a samlidp.ServiceProviderMetadataResolver loads metadata from: a URL or a file, which holds
// an EntityDescriptor, or an EntitiesDescriptor such as the aggregate of a federation.
type MetadataSource struct {
	// URL is the http or https URL of the metadata. Either it or File is set.
	//
	// ASVS v5.0.0-12.3.1: outbound connections must use TLS. They do with an https URL, but an http one is accepted if
	// there is a Verifier, as the signature then authenticates the metadata although nothing encrypts it.
	URL string

	// File is the path of a file that holds the metadata.
	File string

	// Verifier verifies the signature on the root element of the metadata, and only the element that the
	// signature covers is used. A URL must have one, unless AllowUnsigned is set. A file may have one, for a
	// file that comes from somewhere else, and is otherwise trusted as the configuration is.
	//
	// ASVS v5.0.0-9.1.3: keys that messages are validated with must come from a trusted source that was configured, so
	// metadata from a URL must be signed unless AllowUnsigned is set.
	Verifier *MetadataVerifier

	// AllowUnsigned lets a URL be used without a Verifier. The URL must be https, as the certificate of the
	// server is then all that authenticates the metadata (SAML2Int SDP-MD02): whoever can answer for that
	// host, or issue a certificate for it that the HTTPClient trusts, decides which keys are trusted.
	//
	// ASVS v5.0.0-12.3.2: a TLS client must validate the certificate of the server. As that is all that authenticates
	// the metadata here, an http URL is refused.
	AllowUnsigned bool

	// MaxValidity is how far in the future the validUntil of the root element may be. Metadata that is valid for
	// longer is refused (SAML2Int SDP-MD03). Zero means DefaultMetadataMaxValidity. MaxClockSkew is allowed on
	// top of it, as the clock of the publisher may be ahead (SAML2Int SDP-G01), so a publisher that issues
	// metadata for exactly MaxValidity is not refused.
	MaxValidity time.Duration

	// AllowMissingValidUntil accepts metadata whose root element has no validUntil, which SAML2Int SDP-MD03
	// requires to be refused and which is refused by default, from a URL and from a file. It is for the
	// metadata of a single service provider that is maintained by hand. Such metadata never expires: a key in
	// it is trusted until a refresh succeeds that no longer has it. A validUntil that is there must still not
	// have passed, and be no further ahead than MaxValidity, allowing for MaxClockSkew.
	AllowMissingValidUntil bool

	// Filter, when it isn't nil, is called for each service provider in the metadata, and one that it returns
	// false for is not served. The aggregate of a federation names every service provider in it.
	Filter func(metadata *EntityDescriptor) bool

	// MinRefreshInterval, MaxRefreshInterval, RefreshJitter, FetchTimeout and MaxSize are those of
	// samlidp.ServiceProviderMetadataResolverOptions for this source alone, so that the aggregate of a federation can
	// be larger, and be asked for less often, than the metadata of a single service provider in the same resolver. Zero
	// means the value of the resolver. A negative RefreshJitter means none, also if the resolver has one. The interval
	// still follows the cacheDuration and the validUntil of the metadata within these bounds (SAMLMeta §2.3.1, and
	// §4.3.1 as changed by errata E94).
	//
	// ASVS v5.0.0-13.2.6, v5.0.0-15.2.2: a connection to another service must have a timeout and a retry strategy, and
	// what it takes must be bounded. The defaults of the resolver do that, and none of these can turn them off.
	MinRefreshInterval time.Duration
	MaxRefreshInterval time.Duration
	RefreshJitter      float64
	FetchTimeout       time.Duration
	MaxSize            int64
}

// MetadataSourceStatus is the state of a source of a samlidp.ServiceProviderMetadataResolver.
type MetadataSourceStatus struct {
	// Source is the URL or the file.
	Source string

	// Entities is the number of service providers that were loaded, whether or not they have expired since.
	Entities int

	// ValidUntil is the validUntil of the metadata that was loaded, or zero if it has none.
	ValidUntil time.Time

	// LastAttempt and LastSuccess are when the source was last asked, and when that last succeeded.
	LastAttempt time.Time
	LastSuccess time.Time

	// NextRefresh is when a resolver that was started asks again.
	NextRefresh time.Time

	// Err is why the last attempt failed, or nil if it didn't.
	Err error
}

// MetadataClock gives a samlidp.ServiceProviderMetadataResolver the time and the timers that wait for each refresh.
type MetadataClock interface {
	// Now returns the time.
	Now() time.Time

	// NewTimer returns a timer which sends the time on its channel once d has passed.
	NewTimer(d time.Duration) MetadataTimer
}

// MetadataTimer is a timer of a MetadataClock.
type MetadataTimer interface {
	// Chan returns the channel the time is sent on when the timer fires.
	Chan() <-chan time.Time

	// Stop prevents the timer from firing. It returns false if the timer had already fired or been stopped.
	Stop() bool
}
