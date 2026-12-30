// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"net/http"

	"authelia.com/provider/saml/internal/publicnet"
)

// PublicTransport returns the transport of the clients that this module uses when no HTTPClient is set. It only connects to
// public addresses, and not to a loopback, private or link-local one, as the locations in the metadata of a peer could
// otherwise be used to reach what only the server can. It is for an HTTPClient that has a timeout of its own, or that wraps
// the transport. An HTTPClient with any other transport connects wherever that does.
//
// The address is checked when it is connected to, also after a redirect. If the environment has a proxy for the request,
// the proxy may be at any address, and the host of the request is looked up and checked before it is sent. It is refused
// if it can't be looked up, and the proxy may still find another address for it, so it should have rules of its own.
//
// The other settings are those of [http.DefaultTransport] when it is first used. Every call returns the same transport.
func PublicTransport() http.RoundTripper {
	return publicnet.Transport()
}
