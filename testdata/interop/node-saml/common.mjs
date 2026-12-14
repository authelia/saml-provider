// The service providers of node-saml that the fixtures are made and checked with. See README.md.
import { readFileSync } from "node:fs";
import { mock } from "node:test";
import { SAML, ValidateInResponseTo } from "@node-saml/node-saml";

export const here = new URL("./", import.meta.url);
export const cases = JSON.parse(readFileSync(new URL("cases.json", here), "utf8"));
export const read = (path) => readFileSync(new URL(path, here), "utf8");

mock.timers.enable({ apis: ["Date"], now: new Date("2026-01-01T00:00:00Z") });

export const requestID = (c) => `id-${c.id}`;

export const cert = (name) => read(`../keys/${name}.crt`);
const key = (name) => read(`../keys/${name}.key`);

export function serviceProvider(c) {
  const base = `https://${c.sp}.example.com/saml2`;

  return new SAML({
    issuer: `${base}/metadata`,
    callbackUrl: `${base}/acs`,
    logoutCallbackUrl: `${base}/slo`,
    entryPoint: "https://idp.example.com/saml/sso",
    logoutUrl: "https://idp.example.com/saml/slo",
    audience: `${base}/metadata`,
    idpCert: cert("idp-signing-rsa"),
    idpIssuer: "https://idp.example.com/saml/metadata",
    privateKey: key("sp-rsa"),
    publicCert: cert("sp-rsa"),
    decryptionPvk: c.sp === "node-saml-encryption" ? key("sp-rsa") : undefined,
    identifierFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
    wantAssertionsSigned: true,
    wantAuthnResponseSigned: true,
    validateInResponseTo: ValidateInResponseTo.always,
    rejectReplayedAssertions: true,
    // SAMLBind §3.5.4 has no compression on the HTTP-POST binding, and node-saml compresses there too by default.
    skipRequestCompression: c.binding === "post-signed",
    generateUniqueId: () => requestID(c),
    ...c.options,
  });
}
