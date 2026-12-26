// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package golden

import (
	"flag"
	"sync"
)

var update = flag.Bool("test.update-golden", false, "update golden files")

// local is the name of the testdata directory of a package.
const local = "testdata"

var (
	// testdata is the directory that directory returns, once found says it was looked for.
	testdata = local
	found    sync.Once
)
