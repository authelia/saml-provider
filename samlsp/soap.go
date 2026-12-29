// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"fmt"
	"net/http"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

// postSOAP sends envelope to location on the SOAP binding (SAMLBind §3.2) with HTTPClient, and returns the body of the
// answer. A failure of the exchange is one of the given kind.
func (sp *Provider) postSOAP(ctx context.Context, location string, envelope *etree.Element, kind *saml.StatusError) ([]byte, error) {
	if err := samlcore.CheckXMLCharacters(envelope); err != nil {
		return nil, responseFailure(kind, err)
	}

	requestBody, err := samlcore.ElementToBytes(envelope)
	if err != nil {
		return nil, responseFailure(saml.ErrServerError, err)
	}

	responseBody, _, err := samlcore.PostSOAP(ctx, sp.httpClient(ctx), location, requestBody, samlcore.MaxSOAPResponseSize)
	if err != nil {
		return nil, responseFailure(kind, err)
	}

	return responseBody, nil
}

// httpClient returns a copy of HTTPClient, or a client with a timeout that only connects to public addresses, which follows
// no redirects: one would send the signed request somewhere other than the location in the metadata.
func (sp *Provider) httpClient(ctx context.Context) *http.Client {
	client := http.Client{Transport: saml.PublicTransport(), Timeout: defaultSOAPTimeout}
	if configured := sp.Config.GetHTTPClient(ctx); configured != nil {
		client = *configured
	}

	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &client
}

// parseSOAPResponse returns the SAML protocol message with the local name tag that buf, a SOAP envelope, holds, as
// soapAnswerMessage returns it.
func parseSOAPResponse(buf []byte, tag string) (*etree.Element, error) {
	message, err := samlcore.SoapAnswerMessage(buf)
	if err != nil {
		return nil, responseFailure(saml.ErrMalformedRequest, err)
	}

	if message.Tag != tag || message.NamespaceURI() != xmlutil.SAMLProtocolNS {
		return nil, responseFailure(saml.ErrMalformedRequest, fmt.Errorf("cannot find %s:%s element", xmlutil.SAMLProtocolNS, tag))
	}

	return message, nil
}
