// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package timeutil

import (
	"time"
)

// DefaultMaxClockSkew is the MaxClockSkew of an IdentityProvider, a ServiceProvider, a MetadataVerifier or a
// ServiceProviderMetadataResolver that doesn't set one: how far the clock of another party may be behind or ahead.
// SAML2Int SDP-G01 requires a deployment to allow between three and five minutes.
const DefaultMaxClockSkew = 3 * time.Minute

// TimeFormat is the layout that a time is written with: that of xs:dateTime, to the millisecond.
const TimeFormat = "2006-01-02T15:04:05.999Z07:00"
