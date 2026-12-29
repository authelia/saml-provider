// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package publicnet has the transport of the default HTTP clients, which only connects to public addresses. The locations
// that a peer has in its metadata would otherwise let it send requests to what only the server can reach (CWE-918).
package publicnet
