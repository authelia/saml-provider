package saml

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/xmlrv"
)

// These are variables so that they can be changed by tests.
var (
	// maxSOAPResponseSize limits the size of the answer to a message that the service provider sends over SOAP.
	maxSOAPResponseSize int64 = 10 * 1024 * 1024
	// defaultSOAPTimeout is used if neither HTTPClient nor [http.DefaultClient] has a timeout.
	defaultSOAPTimeout = 30 * time.Second
)

// postSOAP sends envelope to location on the SOAP binding (SAMLBind §3.2) with HTTPClient, and returns the body of the
// answer. A failure of the exchange is one of the given kind.
func (sp *ServiceProvider) postSOAP(ctx context.Context, location string, envelope *etree.Element, kind *StatusError) ([]byte, error) {
	requestBody, err := elementToBytes(envelope)
	if err != nil {
		return nil, responseFailure(ErrServerError, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, location, bytes.NewReader(requestBody))
	if err != nil {
		return nil, responseFailure(ErrServerError, err)
	}

	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	// SOAP 1.1 §6.1.1 requires the header and makes its value a quoted string, which SAMLBind §3.2.3 gives.
	req.Header.Set("SOAPAction", `"`+soapActionSAML+`"`)
	// SAMLBind §3.2.3.2.
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Pragma", "no-cache")

	httpClient := *http.DefaultClient
	if httpClient.Timeout == 0 {
		httpClient.Timeout = defaultSOAPTimeout
	}

	if sp.HTTPClient != nil {
		httpClient = *sp.HTTPClient
	}
	// A redirect would send the signed request somewhere other than the location in the metadata.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	response, err := httpClient.Do(req) //nolint:gosec // G704: the URL is from the IdP metadata and redirects are not followed.
	if err != nil {
		return nil, responseFailure(kind, err)
	}

	// The body is only read, so a failure to close it says nothing of what was read.
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return nil, responseFailure(kind, fmt.Errorf("HTTP status %d (%s)", response.StatusCode, response.Status))
	}

	responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxSOAPResponseSize+1))
	if err != nil {
		return nil, responseFailure(kind, err)
	}

	if int64(len(responseBody)) > maxSOAPResponseSize {
		return nil, responseFailure(kind, fmt.Errorf("response too large, the limit is %d bytes", maxSOAPResponseSize))
	}

	return responseBody, nil
}

// parseSOAPResponse returns the SAML protocol message with the local name tag that buf, a SOAP envelope, holds.
func parseSOAPResponse(buf []byte, tag string) (*etree.Element, error) {
	// ensure that the response XML is well-formed before we parse it.
	if err := xmlrv.Validate(buf); err != nil {
		return nil, responseFailure(ErrMalformedRequest, fmt.Errorf("invalid xml: %w", err))
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(buf); err != nil {
		return nil, responseFailure(ErrMalformedRequest, fmt.Errorf("cannot unmarshal response: %w", err))
	}

	if doc.Root() == nil {
		return nil, responseFailure(ErrMalformedRequest, errors.New("invalid xml: no root"))
	}

	message, err := soapEnvelopeMessage(doc.Root(), tag)
	if err != nil {
		return nil, responseFailure(ErrMalformedRequest, err)
	}

	return message, nil
}

// soapEnvelopeMessage returns the SAML protocol message with the local name tag that is the only content of the Body of
// envelope, which must hold nothing else (SAMLBind §3.2.2.1). A header block that is for this recipient and must be
// understood is an error, as none is, and the message must then not be processed (SOAP 1.1 §4.2.3).
func soapEnvelopeMessage(envelope *etree.Element, tag string) (*etree.Element, error) {
	if envelope.NamespaceURI() != soapEnvelopeNS || envelope.Tag != "Envelope" {
		return nil, errors.New("expected a SOAP Envelope")
	}

	for i, headerEl := range envelope.ChildElements() {
		if headerEl.NamespaceURI() != soapEnvelopeNS || headerEl.Tag != "Header" {
			continue
		}

		// SOAP 1.1 §4: there is one at most, and nothing comes before it.
		if i != 0 {
			return nil, errors.New("the Header is not the first element of the SOAP Envelope")
		}

		for _, blockEl := range headerEl.ChildElements() {
			if soapHeaderMustBeUnderstood(blockEl, nil) {
				return nil, fmt.Errorf("%w: %s", errSOAPMustUnderstand, blockEl.FullTag())
			}
		}
	}

	bodyEl, err := findOneChild(envelope, soapEnvelopeNS, "Body")
	if err != nil {
		return nil, err
	}

	if len(bodyEl.ChildElements()) != 1 {
		return nil, errSOAPBodyChildren
	}

	return findOneChild(bodyEl, samlProtocolNS, tag)
}
