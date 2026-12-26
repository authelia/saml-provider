// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package timeutil

import "time"

// Clock is what gives the time, as a Clock of package saml does.
type Clock interface {
	// Now returns the time.
	Now() time.Time
}

// Now returns the time of clock, or of the system if it is nil, in UTC.
func Now(clock Clock) time.Time {
	if clock == nil {
		return time.Now().UTC()
	}

	return clock.Now().UTC()
}
