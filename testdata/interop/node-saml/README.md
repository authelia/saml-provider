# node-saml interop fixtures

These fixtures show that the identity provider works with node-saml, which many Node.js service providers use. It
shares no code with pysaml2, which the fixtures in the parent directory are made with: it signs and verifies with
xml-crypto and decrypts with xml-encryption, where pysaml2 runs xmlsec1 for all three.

As in the parent directory, the proof runs in two directions.

**node-saml to us.** node-saml wrote the service provider metadata in `metadata` and the requests in `requests`.
`TestInteropNodeSAML` and `TestInteropNodeSAMLLogout` replay each request against the identity provider with the clock
stopped at 2026-01-01T00:00:00Z, and assert what the `expect` of the case says. They need nothing but Go.

**Us to node-saml.** `verify.mjs` has node-saml check each response: the signatures of the Response and the assertion,
the audience, the issuer, the `InResponseTo`, the validity period and the NameID. It then changes the response and
requires node-saml to refuse it. This direction only runs when `generate.sh` is run.

## Regenerating

Run `./generate.sh`, which needs Node.js, npm and Go. It installs the versions in `package-lock.json` without running
their install scripts, rewrites `metadata` and `requests`, replays the requests and has node-saml check the responses. It
prints a line for each case and exits non-zero if any fails. The keys are those of `../keys`.

## Cases

The cases are in `cases.json`, with the fields that the parent directory describes, and:

- `options`, the options of node-saml that the case sets, beside those in `common.mjs`;
- `relay_state`, which the identity provider must return unchanged. It has the characters that encoders disagree on:
  the signature of the HTTP-Redirect binding is over the query as it was sent, so encoding it again would break it;
- the binding `logout-redirect-signed`, a LogoutRequest on the HTTP-Redirect binding. The metadata that node-saml
  writes only has a SingleLogoutService for HTTP-POST, so it is answered on that binding.

node-saml compresses a request on the HTTP-POST binding unless it is told not to with `skipRequestCompression`, which
`common.mjs` sets for the cases of that binding. SAMLBind §3.5.4 has the message in base64 and nothing else there, and the
identity provider refuses one that is compressed.

`logout-request.form` is the LogoutRequest of the identity provider, on the HTTP-POST binding, which
`TestInteropNodeSAMLLogoutRequest` records. node-saml checks it and answers it on the HTTP-Redirect binding.

`verify.mjs` also checks the other things that [docs/interop/node-saml.md](../../../docs/interop/node-saml.md) says of
node-saml, so that a new version which changes one of them fails.
