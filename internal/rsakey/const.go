// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package rsakey

// MaximumSize is the longest modulus of an RSA key that is used, in bits. The cost of an operation with an RSA key
// grows with the square of its size, and crypto/rsa has no limit of its own.
//
// ASVS v5.0.0-15.2.2: functionality that costs much has to be protected against overuse, here operations with a key
// that another party chose.
const MaximumSize = 16384
