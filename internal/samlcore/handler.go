// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"mime"
	"net/http"
	"net/url"
)

// IsSOAPRequest reports whether r is a POST with a text/xml body, which a SOAP 1.1 request is, and which no
// front-channel binding sends.
func IsSOAPRequest(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))

	return err == nil && mediaType == "text/xml"
}

// UrlString returns u as a string, which the String method can't do for the result of a call.
func UrlString(u url.URL) string {
	return u.String()
}
