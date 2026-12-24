// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package dsig

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateHonorsThePrefixList(t *testing.T) {
	for _, name := range []string{"signed-info-prefix", "signed-info-default", "reference-default"} {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, validateXmlsec1Fixture(t, name, "prefix-list", func(signed string) string { return signed }))
		})

		t.Run(name+" with a changed namespace", func(t *testing.T) {
			err := validateXmlsec1Fixture(t, name, "prefix-list", func(signed string) string {
				changed := strings.NewReplacer("urn:example:default", "urn:example:other", "http://www.w3.org/2001/XMLSchema", "urn:example:other").Replace(signed)
				require.NotEqual(t, signed, changed)

				return changed
			})
			assert.ErrorContains(t, err, "verif")
		})
	}
}

func TestExcC14nWithDefaultInPrefixList(t *testing.T) {
	input := `<foo:Foo xmlns="urn:baz" xmlns:foo="urn:foo"><foo:Bar></foo:Bar></foo:Foo>`
	runCanonicalizationTest(t, MakeC14N10ExclusiveCanonicalizerWithPrefixList("#default"), input, input)
}
