// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"time"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlsp"
	"authelia.com/provider/saml/samlsp/middleware"
)

func ExampleNew() {
	ctx := context.Background()

	signer, certificate := exampleKeyPair("sp.example.com")

	metadata := &saml.EntityDescriptor{
		EntityID: "https://idp.example.com/metadata",
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.com/sso"}},
		}},
	}

	sp := samlsp.New(&samlsp.Store{
		IDPMetadata: metadata,
	}, &samlsp.Config{
		Key:         signer,
		Certificate: certificate,
		MetadataURL: url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml/metadata"},
		AcsURL:      url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml/acs"},
	})

	request, err := sp.MakeAuthenticationRequestForBinding(ctx, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		panic(err)
	}

	redirect, err := sp.RedirectURL(ctx, request, "")
	if err != nil {
		panic(err)
	}

	fmt.Println(redirect.Host)
	// Output: idp.example.com
}

func ExampleNewIdentityProviderMetadataResolver() {
	ctx := context.Background()

	resolver, err := samlsp.NewIdentityProviderMetadataResolver(samlsp.IdentityProviderMetadataResolverOptions{
		URL: "https://idp.example.com/metadata",
	})
	if err != nil {
		panic(err)
	}

	if err = resolver.Refresh(ctx); err != nil {
		slog.ErrorContext(ctx, "the metadata of the identity provider could not be loaded", "error", err)
	}

	if err = resolver.Start(ctx); err != nil {
		panic(err)
	}

	defer resolver.Close()

	signer, certificate := exampleKeyPair("sp.example.com")

	mw, err := middleware.New(middleware.Options{
		URL:                 url.URL{Scheme: "https", Host: "sp.example.com"},
		Key:                 signer,
		Certificate:         certificate,
		IDPMetadataProvider: resolver,
	})
	if err != nil {
		panic(err)
	}

	http.Handle("/saml/", mw)
}

func exampleKeyPair(host string) (crypto.Signer, *x509.Certificate) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}

	return key, certificate
}
