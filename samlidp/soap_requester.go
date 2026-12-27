// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlidp

import (
	"context"
	"crypto"
	"net/http"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/timeutil"
)

// SOAPRequesterAuthenticator is an interface used by Provider to authenticate the service provider that sent a request
// on the SOAP binding which is not signed. It is the Config.SOAPRequesterAuthenticator field. Each profile on the
// binding has the requester authenticate itself "either by signing the message or using a binding-specific mechanism"
// (SAMLProf §4.4.4.1, §4.5.4.1, §5.4.1, §6.4.1 and §7.4.1), and SAMLBind §3.1.2.2 names SSL/TLS and HTTP as such
// mechanisms. The identity provider verifies a signature itself, and asks an implementation of this interface only
// about a request that has none: it does so by the client certificate of mutual TLS, as
// TLSClientCertificateAuthenticator does, or by a header that a trusted proxy which terminates TLS sets.
//
// SAMLBind §3.1.2.2 warns that transport authentication is not end to end when the message passes through an
// intermediary, so an implementation should only accept what the connection to the identity provider, or a proxy it
// trusts, has authenticated. Whether a service provider may send an unsigned request at all is for the
// implementation to decide, as it is given the metadata of the service provider: one that refuses it keeps a
// signature required of that service provider.
type SOAPRequesterAuthenticator interface {
	// AuthenticateSOAPRequester reports whether r was sent by the service provider of serviceProvider, the metadata
	// of the Issuer of the request, which is not signed. False refuses the request as one that must be signed,
	// which is Requester with RequestDenied. An error is Responder, and is reported to the Observer.
	AuthenticateSOAPRequester(ctx context.Context, r *http.Request, serviceProvider *saml.EntityDescriptor) (bool, error)
}

// TLSClientCertificateAuthenticator is a SOAPRequesterAuthenticator that authenticates a service provider by the
// client certificate of the TLS connection that the request came on. The service provider is authenticated when the
// public key of the leaf certificate it presented is that of a KeyDescriptor of its SPSSODescriptor whose use is
// signing or not given, which errata E62 makes the keys that the service provider uses for TLS as well as for
// signing (SAMLMeta §2.4.1.1). Only the key is compared, as the Metadata Interoperability Profile has a consumer of
// metadata trust the key and not the certificate around it (MetaIOP §2.5.1, §2.6.1).
//
// The TLS server of the identity provider must request a client certificate, with a ClientAuth of
// [tls.RequireAnyClientCert] or one that also verifies it, so that the TLS handshake proves the client holds the
// private key of the certificate. A request with no TLS state, such as one through a proxy that terminates TLS, or
// with no client certificate, is not authenticated.
type TLSClientCertificateAuthenticator struct {
	// Clock gives the time at which a certificate in the metadata must be valid. Nil is the clock of the system.
	Clock saml.Clock

	// IgnoreCertificateValidityPeriod, when it is set, accepts the key of a certificate in the metadata that is expired
	// or not yet valid, as Config.IgnoreSigningCertificateValidityPeriod does for a signature.
	//
	// ASVS v5.0.0-12.1.3: the certificate of the client must be trusted, so its key is only accepted while a
	// certificate in the metadata with that key is valid. That is met unless this is set.
	IgnoreCertificateValidityPeriod bool

	// SigningKeyEnforcer decides whether a key in the metadata may authenticate the service provider, as
	// Config.SigningKeyEnforcer does whether it may verify a signature. Defaults to a DefaultSigningKeyEnforcer with no
	// options set, which refuses an RSA key shorter than 2048 bits and an elliptic curve key on a curve of fewer than
	// 256 bits.
	//
	// DEFAULT MISS ASVS v5.0.0-11.2.3: at least 128 bits of security are required, and an RSA key of 2048 bits, which
	// the default accepts, has 112. A DefaultSigningKeyEnforcer with a MinimumRSAKeySize of 3072 meets it.
	SigningKeyEnforcer SigningKeyEnforcer
}

// AuthenticateSOAPRequester implements SOAPRequesterAuthenticator. An error is metadata whose keys can't be read.
//
// ASVS v5.0.0-12.1.3: a client certificate is only trusted if its key is one that the metadata of the service provider
// has for signing, whatever the certificate says of itself.
func (a TLSClientCertificateAuthenticator) AuthenticateSOAPRequester(ctx context.Context, r *http.Request, serviceProvider *saml.EntityDescriptor) (bool, error) {
	if serviceProvider == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false, nil
	}

	presented, ok := r.TLS.PeerCertificates[0].PublicKey.(interface{ Equal(x crypto.PublicKey) bool })
	if !ok {
		return false, nil
	}

	keys, err := serviceProviderSigningKeys(serviceProvider)
	if err != nil {
		return false, err
	}

	var enforcer SigningKeyEnforcer = DefaultSigningKeyEnforcer{}
	if a.SigningKeyEnforcer != nil {
		enforcer = a.SigningKeyEnforcer
	}

	now := timeutil.Now(a.Clock)

	for _, key := range keys {
		if (!a.IgnoreCertificateValidityPeriod && !key.ValidAt(now)) || !presented.Equal(key.PublicKey) {
			continue
		}

		if enforcer.EnforceSigningKey(ctx, serviceProvider, serviceProviderKeyOf(key)) == nil {
			return true, nil
		}
	}

	return false, nil
}

var (
	_ SOAPRequesterAuthenticator = TLSClientCertificateAuthenticator{}
)
