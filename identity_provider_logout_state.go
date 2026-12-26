// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package saml

// LogoutOutcome is the result of the LogoutRequest sent to one participant of a logout.
type LogoutOutcome string

const (
	// LogoutOutcomePending means no result is known yet.
	LogoutOutcomePending LogoutOutcome = ""

	// LogoutOutcomeSuccess means the service provider reported that it ended the session.
	LogoutOutcomeSuccess LogoutOutcome = "success"

	// LogoutOutcomeFailed means the service provider reported a failure, or the request could not be completed.
	LogoutOutcomeFailed LogoutOutcome = "failed"

	// LogoutOutcomeSkipped means no LogoutRequest was sent to the service provider.
	LogoutOutcomeSkipped LogoutOutcome = "skipped"
)
