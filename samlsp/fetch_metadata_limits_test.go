package samlsp

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/saml/internal/xmlrv"
)

// Metadata is checked by internal/xmlrv before it is parsed, so one over its limits is refused for them.
func TestParseMetadataRefusesOverXMLLimits(t *testing.T) {
	test := NewMiddlewareTest(t)

	_, err := ParseMetadata(test.IDPMetadata)
	require.NoError(t, err)

	// The end of the start tag of the root element, past any XML declaration.
	start := bytes.Index(test.IDPMetadata, []byte("EntityDescriptor"))
	require.True(t, start > 0)

	root := start + bytes.IndexByte(test.IDPMetadata[start:], '>')

	var declarations strings.Builder

	for i := range xmlrv.MaxNamespacesInScope + 1 {
		fmt.Fprintf(&declarations, ` xmlns:limit%d="urn:limit:%d"`, i, i)
	}

	for _, tc := range []struct {
		name          string
		attrs, nested string
		err           error
	}{
		{"too deep", "", strings.Repeat("<a>", xmlrv.MaxDepth) + strings.Repeat("</a>", xmlrv.MaxDepth), xmlrv.ErrTooDeep},
		{"too many namespaces", declarations.String(), "", xmlrv.ErrTooManyNamespaces},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := string(test.IDPMetadata[:root]) + tc.attrs + ">" + tc.nested + string(test.IDPMetadata[root+1:])

			_, err := ParseMetadata([]byte(data))
			assert.ErrorIs(t, err, tc.err)
		})
	}
}

func TestFetchMetadataLimitsSize(t *testing.T) {
	previous := maxMetadataSize
	maxMetadataSize = 1024

	t.Cleanup(func() { maxMetadataSize = previous })

	for _, tc := range []struct {
		name    string
		size    int
		tooMuch bool
	}{
		{"at the limit", 1024, false},
		{"over the limit", 1025, true},
		{"far over the limit", 1 << 20, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(bytes.Repeat([]byte(" "), tc.size))
			}))
			defer server.Close()

			u, err := url.Parse(server.URL)
			require.NoError(t, err)

			_, err = FetchMetadata(context.Background(), server.Client(), *u)
			require.NotNil(t, err)

			if tc.tooMuch {
				assert.ErrorContains(t, err, "too large")
			} else {
				assert.False(t, strings.Contains(err.Error(), "too large"), err.Error())
			}
		})
	}
}

func TestFetchMetadataWithoutClientHasTimeout(t *testing.T) {
	previous := defaultFetchMetadataTimeout
	defaultFetchMetadataTimeout = 50 * time.Millisecond

	t.Cleanup(func() { defaultFetchMetadataTimeout = previous })

	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })

	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	start := time.Now()
	_, err = FetchMetadata(context.Background(), nil, *u)
	require.NotNil(t, err)
	assert.True(t, time.Since(start) < 5*time.Second)
}
