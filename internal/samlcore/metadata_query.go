// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"errors"
	"net/http"
)

// HttpsOnlyClient returns client, which refuses to be redirected to a URL that isn't https. Without a signature the
// certificate of the server is all that authenticates the metadata.
//
// ASVS v5.0.0-12.3.1, v5.0.0-15.3.2: a connection must not fall back to an unencrypted protocol, and a redirect only be
// followed where it is intended, so one that leaves https is refused.
func HttpsOnlyClient(client *http.Client) *http.Client {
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
