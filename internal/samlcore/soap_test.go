// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/xmlutil"
)

func TestSOAPAnswerMessage(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected error
	}{
		{"ShouldReturnMessage", soapTestEnvelope("", soapTestMessage), nil},
		{"ShouldIgnoreHeaderBlockThatNeedNotBeUnderstood", soapTestEnvelope(soapTestHeader(`soapenv:mustUnderstand="0"`), soapTestMessage), nil},
		{"ShouldRejectHeaderBlockThatMustBeUnderstood", soapTestEnvelope(soapTestHeader(`soapenv:mustUnderstand="1"`), soapTestMessage), errSOAPMustUnderstand},
		{"ShouldRejectFault", soapTestEnvelope("", `<soapenv:Fault><faultcode>soapenv:Server</faultcode><faultstring>no</faultstring></soapenv:Fault>`), errSOAPFault},
		{"ShouldRejectHeaderAfterBody", `<soapenv:Envelope xmlns:soapenv="` + xmlutil.SOAPEnvelopeNS + `"><soapenv:Body>` + soapTestMessage + `</soapenv:Body><soapenv:Header/></soapenv:Envelope>`, errSOAPHeaderNotFirst},
		{"ShouldRejectNoBody", `<soapenv:Envelope xmlns:soapenv="` + xmlutil.SOAPEnvelopeNS + `"/>`, errSOAPBody},
		{"ShouldRejectNotEnvelope", soapTestMessage, errSOAPNotEnvelope},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			message, err := SoapAnswerMessage([]byte(tc.have))
			if tc.expected != nil {
				require.ErrorIs(t, err, tc.expected)
				assert.Nil(t, message)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, xmlutil.SOAPEnvelopeNS, message.SelectAttrValue("xmlns:soapenv", ""))
			assert.Nil(t, message.Parent())
		})
	}
}

func TestPostSOAP(t *testing.T) {
	var received http.Header

	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()

		_, _ = w.Write([]byte(soapTestEnvelope("", soapTestMessage)))
	}))
	server.Start()

	body, overTLS, err := PostSOAP(context.Background(), server.Client(), server.URL, []byte(soapTestEnvelope("", soapTestMessage)), SoapMaxMessageSize)
	require.NoError(t, err)
	assert.Equal(t, soapTestEnvelope("", soapTestMessage), string(body))
	assert.False(t, overTLS)
	assert.Equal(t, "text/xml; charset=utf-8", received.Get("Content-Type"))
	assert.Equal(t, `"`+SoapActionSAML+`"`, received.Get("SOAPAction"))
	assert.Equal(t, "no-cache, no-store", received.Get("Cache-Control"))
	assert.Equal(t, "no-cache", received.Get("Pragma"))

	_, _, err = PostSOAP(context.Background(), server.Client(), server.URL, nil, 10)
	assert.ErrorContains(t, err, "larger than 10 bytes")
}
