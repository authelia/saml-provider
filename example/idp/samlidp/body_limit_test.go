package samlidp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdminBodiesAreLimited(t *testing.T) {
	for path, body := range map[string]func() io.Reader{
		"/users/big":           func() io.Reader { return oversizedBody(`{"given_name":"`, `"}`) },
		"/users/paddedbig":     func() io.Reader { return paddedBody(`{"given_name":"x"}`) },
		"/shortcuts/big":       func() io.Reader { return oversizedBody(`{"service_provider":"`, `"}`) },
		"/shortcuts/paddedbig": func() io.Reader { return paddedBody(`{"service_provider":"x"}`) },
		"/services/big": func() io.Reader {
			return oversizedBody(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://big.example.com/`, `"/>`)
		},
	} {
		t.Run(path, func(t *testing.T) {
			test := NewServerTest(t)
			w := httptest.NewRecorder()
			test.Server.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "https://idp.example.com"+path, body()))
			assert.Equal(t, w.Code, http.StatusRequestEntityTooLarge)

			keys, err := test.Store.List(context.Background(), strings.TrimSuffix(strings.TrimSuffix(path, "big"), "padded"))
			require.NoError(t, err)
			assert.Len(t, keys, 0)
		})
	}
}

func oversizedBody(prefix, suffix string) io.Reader {
	return io.MultiReader(strings.NewReader(prefix), strings.NewReader(strings.Repeat("a", maxAdminBodySize)), strings.NewReader(suffix))
}

func paddedBody(object string) io.Reader {
	return io.MultiReader(strings.NewReader(object), strings.NewReader(strings.Repeat(" ", maxAdminBodySize)))
}
