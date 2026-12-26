// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

func TestUntrustedValue(t *testing.T) {
	assert.Equal(t, UntrustedValue("https://sp.example.com/saml2/metadata"), "https://sp.example.com/saml2/metadata")
	assert.Equal(t, UntrustedValue(strings.Repeat("a", MaxUntrustedValueLength)), strings.Repeat("a", MaxUntrustedValueLength))
	assert.Equal(t, UntrustedValue(strings.Repeat("a", MaxUntrustedValueLength+1)), strings.Repeat("a", MaxUntrustedValueLength)+fmt.Sprintf("... (%d bytes)", MaxUntrustedValueLength+1))

	cut := UntrustedValue("a" + strings.Repeat("é", MaxUntrustedValueLength))
	assert.True(t, utf8.ValidString(cut))
	assert.True(t, strings.HasSuffix(cut, fmt.Sprintf("... (%d bytes)", 1+2*MaxUntrustedValueLength)))
}
