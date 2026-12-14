package samlsp

import "time"

type testClock struct{}

func (testClock) Now() time.Time {
	return testNow()
}
