// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package testsaml

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/url"

	"authelia.com/provider/saml/internal/samlcore"
)

// ParseRedirectRequest returns the decoded SAML AuthnRequest from an HTTP-Redirect URL. One that inflates to more than
// a Provider accepts is an error.
func ParseRedirectRequest(u *url.URL) ([]byte, error) {
	compressedRequest, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		return nil, fmt.Errorf("cannot decode request: %s", err)
	}

	buf, err := io.ReadAll(samlcore.NewSaferFlateReader(bytes.NewReader(compressedRequest)))
	if err != nil {
		return nil, fmt.Errorf("cannot decompress request: %s", err)
	}

	return buf, nil
}

// ParseRedirectResponse returns the decoded SAML LogoutResponse from an HTTP-Redirect URL. One that inflates to more than
// a Provider accepts is an error.
func ParseRedirectResponse(u *url.URL) ([]byte, error) {
	compressedResponse, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLResponse"))
	if err != nil {
		return nil, fmt.Errorf("cannot decode response: %s", err)
	}

	buf, err := io.ReadAll(samlcore.NewSaferFlateReader(bytes.NewReader(compressedResponse)))
	if err != nil {
		return nil, fmt.Errorf("cannot decompress response: %s", err)
	}

	return buf, nil
}
