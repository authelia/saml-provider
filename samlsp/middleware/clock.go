// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"time"

	"authelia.com/provider/saml"
)

// clockTime returns the time of clock, or of the system if it is nil.
func clockTime(clock saml.Clock) time.Time {
	if clock == nil {
		return time.Now()
	}

	return clock.Now()
}

// metadataClock is a saml.MetadataClock with the time of a saml.Clock and the timers of the system.
type metadataClock struct {
	saml.Clock
}

// NewTimer implements saml.MetadataClock.
func (metadataClock) NewTimer(d time.Duration) saml.MetadataTimer {
	return metadataTimer{time.NewTimer(d)}
}

// metadataTimer is a saml.MetadataTimer of the time package.
type metadataTimer struct {
	*time.Timer
}

// Chan implements saml.MetadataTimer.
func (t metadataTimer) Chan() <-chan time.Time {
	return t.C
}
