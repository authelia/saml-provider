// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package rsakey

// MaximumSize is the longest modulus of an RSA key that is used, in bits. The cost of an operation with an RSA key
// grows with the square of its size, and crypto/rsa has no limit of its own.
const MaximumSize = 16384
