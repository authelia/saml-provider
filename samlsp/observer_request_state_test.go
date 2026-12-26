// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"authelia.com/provider/saml"
)

func eventsOfKind(observer *saml.RecordingObserver, kind saml.EventKind) []saml.Event {
	var events []saml.Event

	for _, event := range observer.Events() {
		if event.Kind == kind {
			events = append(events, event)
		}
	}

	return events
}
