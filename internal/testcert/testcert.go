// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package testcert makes the keys and self-signed certificates of tests.
package testcert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// Option changes the template of a certificate before it is made.
type Option func(*x509.Certificate)

// CommonName sets the common name of the subject, which is "test" by default.
func CommonName(name string) Option {
	return func(template *x509.Certificate) { template.Subject = pkix.Name{CommonName: name} }
}

// Validity sets the period in which the certificate is valid, which is an hour either side of when it is made by
// default.
func Validity(notBefore, notAfter time.Time) Option {
	return func(template *x509.Certificate) { template.NotBefore, template.NotAfter = notBefore, notAfter }
}

// KeyUsage sets the KeyUsage extension, which is absent by default.
func KeyUsage(usage x509.KeyUsage) Option {
	return func(template *x509.Certificate) { template.KeyUsage = usage }
}

// SerialNumber sets the serial number, which is 1 by default.
func SerialNumber(serial int64) Option {
	return func(template *x509.Certificate) { template.SerialNumber = big.NewInt(serial) }
}

// Create returns a certificate of key which key signs, with the defaults that the options change.
func Create(key crypto.Signer, options ...Option) (*x509.Certificate, error) {
	now := time.Now()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}

	for _, option := range options {
		option(template)
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}

	return x509.ParseCertificate(der)
}

// New is Create, which fails the test if the certificate can't be made.
func New(tb testing.TB, key crypto.Signer, options ...Option) *x509.Certificate {
	tb.Helper()

	certificate, err := Create(key, options...)
	if err != nil {
		tb.Fatalf("testcert: %v", err)
	}

	return certificate
}

// NewFor is New for a certificate of public, which is not the key of signer, who signs it. It is for a key that has
// no private key, such as that of RSAPublicKeyOfSize.
func NewFor(tb testing.TB, public crypto.PublicKey, signer crypto.Signer, options ...Option) *x509.Certificate {
	tb.Helper()

	now := time.Now()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}

	for _, option := range options {
		option(template)
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, public, signer)
	if err != nil {
		tb.Fatalf("testcert: %v", err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatalf("testcert: %v", err)
	}

	return certificate
}

// RSAPublicKeyOfSize returns an RSA public key whose modulus has that many bits. Nobody has its private key, and it
// takes no time to make, which a real key of thousands of bits does.
func RSAPublicKeyOfSize(bits int) *rsa.PublicKey {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))

	return &rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537}
}

// RSA returns a new 2048-bit RSA key, and fails the test if it can't be made.
func RSA(tb testing.TB) *rsa.PrivateKey {
	tb.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("testcert: %v", err)
	}

	return key
}

// ECDSA returns a new ECDSA key on the curve, and fails the test if it can't be made.
func ECDSA(tb testing.TB, curve elliptic.Curve) *ecdsa.PrivateKey {
	tb.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		tb.Fatalf("testcert: %v", err)
	}

	return key
}
