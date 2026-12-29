// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlcore

import (
	"compress/flate"
	"fmt"
	"io"
)

// NewSaferFlateReader returns what inflates r and fails once what is inflated is larger than a message may be, so that
// a small message can't be inflated into one that uses the memory up.
//
// ASVS v5.0.0-15.2.2: functionality that costs much has to be protected against overuse, so what is inflated is
// bounded.
func NewSaferFlateReader(r io.Reader) io.ReadCloser {
	return &saferFlateReader{r: flate.NewReader(r)}
}

type saferFlateReader struct {
	r     io.ReadCloser
	count int
}

// Read reads at most one byte past the limit, and fails if it is given it, so that a message of exactly
// flateUncompressLimit bytes is read in full whatever the size of p.
func (r *saferFlateReader) Read(p []byte) (n int, err error) {
	if remaining := flateUncompressLimit - r.count; len(p) > remaining+1 {
		p = p[:remaining+1]
	}

	n, err = r.r.Read(p)
	r.count += n

	if r.count > flateUncompressLimit {
		return 0, fmt.Errorf("flate: uncompress limit exceeded (%d bytes)", flateUncompressLimit)
	}

	return n, err
}

func (r *saferFlateReader) Close() error {
	return r.r.Close()
}
