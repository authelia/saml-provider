// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp_test

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

func ExampleNew() {
	ctx := context.Background()

	keyPair, err := tls.LoadX509KeyPair("myservice.cert", "myservice.key")
	if err != nil {
		panic(err)
	}

	keyPair.Leaf, err = x509.ParseCertificate(keyPair.Certificate[0])
	if err != nil {
		panic(err)
	}

	idpMetadata, err := saml.NewIdentityProviderMetadataResolver(saml.IdentityProviderMetadataResolverOptions{
		URL: "https://idp.example.com/saml/metadata",
	})
	if err != nil {
		panic(err)
	}

	if err = idpMetadata.Refresh(ctx); err != nil {
		panic(err)
	}

	if err = idpMetadata.Start(ctx); err != nil {
		panic(err)
	}

	defer idpMetadata.Close()

	middleware, err := samlsp.New(samlsp.Options{
		URL:                 url.URL{Scheme: "https", Host: "sp.example.com"},
		Key:                 keyPair.PrivateKey.(crypto.Signer),
		Certificate:         keyPair.Leaf,
		IDPMetadataProvider: idpMetadata,
		SignRequest:         true,
	})
	if err != nil {
		panic(err)
	}

	hello := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "Hello, %s!", samlsp.AttributeFromContext(r.Context(), "displayName"))
	})

	mux := http.NewServeMux()
	mux.Handle("/hello", middleware.RequireAccount(hello))
	mux.Handle("/saml/", middleware)
	mux.HandleFunc("POST /logout", middleware.HandleStartLogout)

	server := &http.Server{
		Addr:              ":8000",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	if err = server.ListenAndServe(); err != nil {
		panic(err)
	}
}
