// The service providers of node-saml that the fixtures are made and checked with. See README.md.
import { readFileSync } from "node:fs";
import { mock } from "node:test";
import { SAML, ValidateInResponseTo } from "@node-saml/node-saml";

export const here = new URL("./", import.meta.url);
export const cases = JSON.parse(readFileSync(new URL("cases.json", here), "utf8"));
export const read = (path) => readFileSync(new URL(path, here), "utf8");

mock.timers.enable({ apis: ["Date"], now: new Date("2026-01-01T00:00:00Z") });

// The LogoutRequest of the identity provider of this module, which TestInteropNodeSAMLLogoutRequest records.
export const LOGOUT_REQUEST = "logout-request.form";
export const readLogoutRequest = () => Object.fromEntries(new URLSearchParams(read(LOGOUT_REQUEST)));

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
    // Without this the metadata asks for no attributes, and the identity provider releases none.
    metadataAttributeConsumingServices: c.sp === "node-saml-encryption" ? [{
      "@index": "0",
      ServiceName: [{ "@xml:lang": "en", "#text": "Interop" }],
      RequestedAttribute: [{ "@Name": "urn:oid:0.9.2342.19200300.100.1.3", "@NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri" }],
    }] : undefined,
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
