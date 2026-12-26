// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package rsakey bounds the size of the RSA keys that are used.
package rsakey

import (
	"crypto"
	"crypto/rsa"
	"fmt"
)

// Check returns an error if public is an RSA public key whose modulus is longer than MaximumSize. A key of another
// type, and one that is nil or has no modulus, is not checked.
func Check(public crypto.PublicKey) error {
	key, ok := public.(*rsa.PublicKey)
	if !ok || key == nil || key.N == nil {
		return nil
	}

	if size := key.N.BitLen(); size > MaximumSize {
		return fmt.Errorf("the RSA key is %d-bit, longer than the maximum of %d bits", size, MaximumSize)
	}

	return nil
}

// CheckPrivate returns an error if private has an RSA public key whose modulus is longer than MaximumSize. A key
// that has no Public method is not checked, nor is a nil *[rsa.PrivateKey].
func CheckPrivate(private crypto.PrivateKey) error {
	if key, ok := private.(*rsa.PrivateKey); ok {
		if key == nil {
			return nil
		}

		return Check(&key.PublicKey)
	}

	if key, ok := private.(interface{ Public() crypto.PublicKey }); ok && key != nil {
		return Check(key.Public())
	}

	return nil
}
