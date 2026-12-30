// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/publicnet"
	"authelia.com/provider/saml/internal/xmlrv"
)

func TestParseMetadataRefusesOverXMLLimits(t *testing.T) {
	test := NewMiddlewareTest(t)

	_, err := ParseMetadata(test.IDPMetadata, MetadataOptions{})
	require.NoError(t, err)

	start := bytes.Index(test.IDPMetadata, []byte("EntityDescriptor"))
	require.True(t, start > 0)

	root := start + bytes.IndexByte(test.IDPMetadata[start:], '>')

	var declarations strings.Builder

	for i := range xmlrv.MaxNamespacesInScope + 1 {
		fmt.Fprintf(&declarations, ` xmlns:limit%d="urn:limit:%d"`, i, i)
	}

	testCases := []struct {
		name                  string
		haveAttrs, haveNested string
		expected              error
	}{
		{"TooDeep", "", strings.Repeat("<a>", xmlrv.MaxDepth) + strings.Repeat("</a>", xmlrv.MaxDepth), xmlrv.ErrTooDeep},
		{"TooManyNamespaces", declarations.String(), "", xmlrv.ErrTooManyNamespaces},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data := string(test.IDPMetadata[:root]) + tc.haveAttrs + ">" + tc.haveNested + string(test.IDPMetadata[root+1:])

			_, err := ParseMetadata([]byte(data), MetadataOptions{})
			assert.ErrorIs(t, err, tc.expected)
		})
	}
}

func TestFetchMetadataLimitsSize(t *testing.T) {
	previous := maxMetadataSize
	maxMetadataSize = 1024

	t.Cleanup(func() { maxMetadataSize = previous })

	testCases := []struct {
		name     string
		have     int
		expected bool
	}{
		{"AtTheLimit", 1024, false},
		{"OverTheLimit", 1025, true},
		{"FarOverTheLimit", 1 << 20, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(bytes.Repeat([]byte(" "), tc.have))
			}))
			server.StartTLS()

			u, err := url.Parse(server.URL)
			require.NoError(t, err)

			_, err = FetchMetadata(context.Background(), server.Client(), *u, MetadataOptions{})
			require.NotNil(t, err)

			if tc.expected {
				assert.ErrorContains(t, err, "metadata is larger")
			} else {
				assert.False(t, strings.Contains(err.Error(), "metadata is larger"), err.Error())
			}
		})
	}
}

func TestFetchMetadataWithoutClientHasTimeout(t *testing.T) {
	previous := defaultFetchMetadataTimeout
	defaultFetchMetadataTimeout = 50 * time.Millisecond

	t.Cleanup(func() { defaultFetchMetadataTimeout = previous })

	release := make(chan struct{})
	server := httptest.NewTestServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	server.Start()
	t.Cleanup(func() { close(release) })

	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	options := MetadataOptions{EntityID: idp1, Verifier: &saml.MetadataVerifier{Certificates: []*x509.Certificate{{}}}}

	_, err = FetchMetadata(context.Background(), nil, *u, options)
	require.ErrorIs(t, err, publicnet.ErrNotPublic)

	public := publicnet.Transport
	publicnet.Transport = func() http.RoundTripper { return http.DefaultTransport }

	t.Cleanup(func() { publicnet.Transport = public })

	start := time.Now()
	_, err = FetchMetadata(context.Background(), nil, *u, options)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.True(t, time.Since(start) < 5*time.Second)
}
