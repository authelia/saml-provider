// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

import "time"

// Clock gives the time to whatever it is set on, such as an IdentityProvider or a ServiceProvider: the time of what it
// issues, and the time at which what it receives must be valid, the certificates that signatures are verified with
// included. A Clock that isn't set is that of the system. It must be safe for concurrent use.
//
// The time must not go back while the same ReplayStore is used, as a store forgets a message once it has expired, and
// the message would be accepted again at an earlier time.
type Clock interface {
	// Now returns the time.
	Now() time.Time
}

// FixedClock is a Clock that is always at the same time, for tests, and to verify a message as of a given time.
type FixedClock time.Time

// Now implements Clock.
func (c FixedClock) Now() time.Time {
	return time.Time(c)
}

// clockTime returns the time of clock, or of the system if it is nil, in UTC.
func clockTime(clock Clock) time.Time {
	if clock == nil {
		return time.Now().UTC()
	}

	return clock.Now().UTC()
}
