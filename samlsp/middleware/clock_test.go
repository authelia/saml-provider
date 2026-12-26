// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package middleware

import (
	"testing"
	"time"
)

type testClock struct{}

func (testClock) Now() time.Time {
	return testNow()
}

func setTestNow(t testing.TB, now time.Time) {
	t.Helper()

	previous := testNow

	t.Cleanup(func() { testNow = previous })

	testNow = func() time.Time { return now }
}
