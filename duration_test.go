package saml

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDuration(t *testing.T) {
	for i, testCase := range durationMarshalTests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			actual, err := Duration(testCase.in).MarshalText()
			assert.NoError(t, err)
			assert.Equal(t, testCase.expected, actual)
		})
	}
}

func TestDurationUnmarshal(t *testing.T) {
	for i, testCase := range durationUnmarshalTests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			var actual Duration

			err := actual.UnmarshalText(testCase.in)
			if testCase.err == nil {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, testCase.err.Error())
			}

			assert.Equal(t, Duration(testCase.expected), actual)
		})
	}
}
