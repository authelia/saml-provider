// Package main contains an example service provider implementation.
package main

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
)

var samlMiddleware *samlsp.Middleware

func hello(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "Hello, %s!", samlsp.AttributeFromContext(r.Context(), "displayName"))
}

func main() {
	keyPair, err := tls.LoadX509KeyPair("myservice.cert", "myservice.key")
	if err != nil {
		panic(err) // TODO handle error
	}
	keyPair.Leaf, err = x509.ParseCertificate(keyPair.Certificate[0])
	if err != nil {
		panic(err) // TODO handle error
	}

	idpMetadata, err := saml.NewIdentityProviderMetadataResolver(saml.IdentityProviderMetadataResolverOptions{
		URL: "https://samltest.id/saml/idp",
	})
	if err != nil {
		panic(err) // TODO handle error
	}
	if err = idpMetadata.Refresh(context.Background()); err != nil {
		panic(err) // TODO handle error
	}
	if err = idpMetadata.Start(context.Background()); err != nil {
		panic(err) // TODO handle error
	}

	rootURL, err := url.Parse("http://localhost:8000")
	if err != nil {
		panic(err) // TODO handle error
	}

	samlMiddleware, _ = samlsp.New(samlsp.Options{
		URL:                 *rootURL,
		Key:                 keyPair.PrivateKey.(*rsa.PrivateKey),
		Certificate:         keyPair.Leaf,
		IDPMetadataProvider: idpMetadata,
		SignRequest:         true,
	})
	app := http.HandlerFunc(hello)

	http.Handle("/hello", samlMiddleware.RequireAccount(app))
	http.Handle("/saml/", samlMiddleware)
	http.HandleFunc("/logout", samlMiddleware.HandleStartLogout)

	server := &http.Server{
		Addr:              ":8080",
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
