// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlrv

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func benchmarkWrap(size int, fill func(budget int) string) string {
	return "<r>" + fill(size-len("<r></r>")) + "</r>"
}

func benchmarkElement(size int, attr func(i int) string) string {
	var b strings.Builder

	b.WriteString("<r")

	for i := 0; ; i++ {
		s := attr(i)
		if b.Len()+len(s)+len("/>") > size {
			break
		}

		b.WriteString(s)
	}

	b.WriteString("/>")

	return b.String()
}

func benchmarkName(i int) string {
	const letters = "abcdefghijklmnopqrstuvwyzABCDEFGHIJKLMNOPQRSTUVWYZ"

	name := []byte{}

	for i++; i > 0; i = (i - 1) / len(letters) {
		name = append(name, letters[(i-1)%len(letters)])
	}

	return string(name)
}

func BenchmarkValidateAdversarial(b *testing.B) {
	for _, document := range benchmarkDocuments {
		for _, size := range benchmarkSizes {
			b.Run(fmt.Sprintf("%s/%dKiB", document.name, size>>10), func(b *testing.B) {
				data := []byte(document.make(size))

				require.LessOrEqual(b, len(data), size)

				benchmarkValidate(b, data)
			})
		}
	}
}

func BenchmarkValidateOverLimits(b *testing.B) {
	for _, document := range []struct {
		name string
		data string
		err  error
	}{
		{"too deep", strings.Repeat("<a>", 16<<10/len("<a>")), ErrTooDeep},
		{"too many namespaces", benchmarkElement(16<<10, func(i int) string { return " xmlns:" + benchmarkName(i) + `=""` }), ErrTooManyNamespaces},
	} {
		b.Run(document.name, func(b *testing.B) {
			data := []byte(document.data)

			require.ErrorIs(b, Validate(data), document.err)

			b.ReportAllocs()
			b.SetBytes(int64(len(data)))

			for b.Loop() {
				if err := Validate(data); err == nil {
					b.Fatal("the document was not refused")
				}
			}
		})
	}
}

func BenchmarkValidateAuthnRequest(b *testing.B) {
	benchmarkValidate(b, []byte(benchmarkAuthnRequest))
}

func benchmarkValidate(b *testing.B, data []byte) {
	b.Helper()

	require.NoError(b, Validate(data))

	b.ReportAllocs()
	b.SetBytes(int64(len(data)))

	for b.Loop() {
		if err := Validate(data); err != nil {
			b.Fatal(err)
		}
	}
}
