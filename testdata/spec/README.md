# Examples of the specifications

These are the examples that the SAML specifications have of messages, metadata and bindings. `TestSpecExample…` in
`spec_examples_test.go` reads each, writes it again, and compares the two, so that what the module doesn't keep is
listed there and nothing else is lost without a test failing.

`extract.py` takes them from the text of the specifications in `spec/`. `examples.json` says which lines each comes from,
and what had to be changed for it to be used, with the reason. Run it after changing that file:

```shell
python3 testdata/spec/extract.py
```

With `--check` it writes nothing, and exits non-zero if a file isn't what the specification has.

## Mistakes in the examples

The examples are not normative, and some don't follow the text they illustrate. They are kept as they are.

| Example | What is wrong |
| --- | --- |
| SAMLBind §3.4.8 | The `SigAlg` of both messages is `http://www.w3.org/200/09/xmldsig#rsa-sha1`. The year should be 2000. |
| SAMLBind §3.6.7 | The `Artifact` of both `ArtifactResolve` messages is in the assertion namespace. SAMLCore §3.5.1 has it in that of the protocol. |
| SimpleSign §2.11 | The `SAMLResponse` of the second form is a `LogoutRequest`. |
| SAMLMeta §2.6 and others | Keys, certificates and signatures are placeholders, such as `...`. |

These have an example that isn't well-formed XML, and that is therefore not here: SAMLBind §3.2, the ECP profile of
SAMLProf §4.2 and the session token profile §8.
