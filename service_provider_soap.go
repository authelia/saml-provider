// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import (
	"context"
	"fmt"
	"net/http"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/xmlutil"
)

// postSOAP sends envelope to location on the SOAP binding (SAMLBind §3.2) with HTTPClient, and returns the body of the
// answer. A failure of the exchange is one of the given kind.
func (sp *ServiceProvider) postSOAP(ctx context.Context, location string, envelope *etree.Element, kind *StatusError) ([]byte, error) {
	if err := checkXMLCharacters(envelope); err != nil {
		return nil, responseFailure(kind, err)
	}

	requestBody, err := elementToBytes(envelope)
	if err != nil {
		return nil, responseFailure(ErrServerError, err)
	}

	httpClient := *http.DefaultClient
	if httpClient.Timeout == 0 {
		httpClient.Timeout = defaultSOAPTimeout
	}

	if sp.Config.GetHTTPClient(ctx) != nil {
		httpClient = *sp.Config.GetHTTPClient(ctx)
	}
	// A redirect would send the signed request somewhere other than the location in the metadata.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	responseBody, _, err := postSOAP(ctx, &httpClient, location, requestBody, maxSOAPResponseSize)
	if err != nil {
		return nil, responseFailure(kind, err)
	}

	return responseBody, nil
}

// parseSOAPResponse returns the SAML protocol message with the local name tag that buf, a SOAP envelope, holds, as
// soapAnswerMessage returns it.
func parseSOAPResponse(buf []byte, tag string) (*etree.Element, error) {
	message, err := soapAnswerMessage(buf)
	if err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	if message.Tag != tag || message.NamespaceURI() != xmlutil.SAMLProtocolNS {
		return nil, responseFailure(ErrMalformedRequest, fmt.Errorf("cannot find %s:%s element", xmlutil.SAMLProtocolNS, tag))
	}

	return message, nil
}
