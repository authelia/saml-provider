// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package sphook

// Of returns the API of a *samlsp.ServiceProvider. Package samlsp sets it.
var Of func(sp any) API
