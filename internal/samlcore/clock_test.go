// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"time"
)

type testClock struct{}

func (testClock) Now() time.Time {
	return testNow()
}
