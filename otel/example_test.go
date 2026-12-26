// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlotel_test

import (
	"fmt"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/samlidp"

	samlotel "authelia.com/provider/saml/otel"
)

func Example() {
	// Without options the global providers are used.
	instrumentation, err := samlotel.New()
	if err != nil {
		fmt.Println(err)

		return
	}

	config := &samlidp.Config{
		// The first keeps the log, which an Observer that is set otherwise replaces.
		Observer:   saml.Observers{saml.SlogObserver{}, instrumentation.Observer()},
		HTTPClient: instrumentation.HTTPClient(nil),
	}

	_ = config
}
