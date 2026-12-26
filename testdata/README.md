<!--
SPDX-FileCopyrightText: 2026 Authelia

SPDX-License-Identifier: BSD-2-Clause
-->

# Test data

The files that the tests of more than one package read. A test names one by its path in this directory, with package
`internal/golden`. A package with a `testdata` directory of its own, such as `xmlenc`, reads that one instead.

| Directory   | What it has |
|:------------|:------------|
| `keys`      | The keys and certificates of the fixtures. `idp` and `sp` have the same key. The rest is in `interop/keys`. |
| `idp`       | What the tests of the identity provider send it, and what it is expected to answer. |
| `sp`        | What the service provider is expected to write, and the artifact response that it reads. |
| `metadata`  | Metadata that is parsed or is expected to be written. |
| `responses` | Responses of other implementations, in a directory for each, with the metadata of the identity provider that made them. |
| `xsw`       | Responses with a signature wrapping attack, one for each of its permutations. |
| `spec`      | The examples of the SAML specifications. |
| `interop`   | Messages that were exchanged with other implementations, and what makes them. See [its README](interop/README.md). |

The extension says how a file is encoded: `.b64` is a message as the HTTP-POST binding has it, in base64, `.url` is a URL and
`.query` a query string.

`go test ./samlidp ./samlsp . -test.update-golden` writes what is expected again. Look at the difference before it is committed.
