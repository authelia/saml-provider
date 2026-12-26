// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

// Package xmlrv rejects an XML document with a token that encoding/xml doesn't read back unchanged once it has
// written it. Such a token is one that parsers may disagree about, so rejecting it before the document is parsed is a
// mitigation for some differences between parsers. It also rejects a document that nests its elements, or declares
// namespaces in scope at an element, past limits that no SAML message comes near, as both make the work done on it
// before its signature is verified grow faster than its size.
package xmlrv
