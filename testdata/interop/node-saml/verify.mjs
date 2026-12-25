// Has node-saml check the response of the identity provider to each case, from the directory that TestInteropNodeSAML
// wrote them to. Prints a line for each case and exits non-zero if any is rejected. See README.md.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { deflateRawSync, inflateRawSync } from "node:zlib";
import { cases, readLogoutRequest, requestID, serviceProvider } from "./common.mjs";

const dir = process.argv[2];
let failed = false;

// alter changes a message after it was signed. It must then be refused, or accepting the original would prove nothing.
const alter = (encoded) => {
  const message = Buffer.from(encoded, "base64").toString();
  const altered = message.replace('IssueInstant="2026-', 'IssueInstant="2025-');
  assert.notEqual(altered, message);
  return Buffer.from(altered).toString("base64");
};

async function login(c, encoded) {
  const sp = serviceProvider(c);

  await sp.cacheProvider.saveAsync(requestID(c), new Date().toISOString());

  const { profile } = await sp.validatePostResponseAsync({ SAMLResponse: encoded });

  assert.equal(profile.inResponseTo, requestID(c));
  // node-saml accepts an assertion with an EncryptedID or an EncryptedAttribute, and leaves them out of the profile.
  assert.equal(profile.nameIDFormat, c.expect.encrypted_name_id ? undefined : c.expect.name_id_format);
  if (c.expect.encrypted_name_id) assert.equal(profile.nameID, undefined);
  for (const name of Object.keys(c.expect.encrypted_attributes ?? {})) assert.equal(profile[name], undefined);
  if (c.expect.name_id) assert.equal(profile.nameID, c.expect.name_id);

  await sp.cacheProvider.saveAsync(requestID(c), new Date().toISOString());
  await assert.rejects(sp.validatePostResponseAsync({ SAMLResponse: alter(encoded) }), /signature/i);
}

// defaults has node-saml check a response twice with the options that it has by default, at another address than the one
// that the response is for. It accepts both, as docs/interop/node-saml.md says.
async function defaults(encoded) {
  const options = { callbackUrl: "https://other.example.com/acs", validateInResponseTo: undefined, rejectReplayedAssertions: undefined };
  const sp = serviceProvider({ id: "defaults", sp: "node-saml", options });
  for (let i = 0; i < 2; i++) assert.ok((await sp.validatePostResponseAsync({ SAMLResponse: encoded })).profile);
}

async function logout(c, encoded) {
  const validate = async (SAMLResponse) => {
    const sp = serviceProvider(c);
    await sp.cacheProvider.saveAsync(requestID(c), new Date().toISOString());
    return sp.validatePostResponseAsync({ SAMLResponse });
  };

  assert.equal((await validate(encoded)).loggedOut, true);
  await assert.rejects(validate(alter(encoded)), /signature/i);
}

for (const c of cases) {
  try {
    const data = readFileSync(join(dir, c.id), "utf8");
    await (c.binding === "logout-redirect-signed" ? logout(c, data) : login(c, data));
    console.log(`pass ${c.id}`);
  } catch (err) {
    failed = true;
    console.log(`FAIL ${c.id}: ${err.stack}`);
  }
}

// What docs/interop/node-saml.md says node-saml does. Once one of these fails, change that page.
const unsignedQuery = () => {
  const signed = Buffer.from(readLogoutRequest().SAMLRequest, "base64").toString();
  const unsigned = signed.replace(/<ds:Signature.*<\/ds:Signature>/s, "");
  assert.notEqual(unsigned, signed);
  return new URLSearchParams({ SAMLRequest: deflateRawSync(unsigned).toString("base64") }).toString();
};

const facts = {
  "refuses a LogoutRequest that was changed": async (sp) => {
    await assert.rejects(sp.validatePostRequestAsync({ SAMLRequest: alter(readLogoutRequest().SAMLRequest) }), /signature/i);
  },
  "refuses an unsigned LogoutRequest given as the query string": async (sp) => {
    await assert.rejects(sp.validateRedirectAsync(unsignedQuery()), /no Signature/);
  },
  "accepts an unsigned LogoutRequest given as a parsed query": async (sp) => {
    const query = unsignedQuery();
    const { loggedOut } = await sp.validateRedirectAsync(Object.fromEntries(new URLSearchParams(query)), query);
    assert.equal(loggedOut, true);
  },
  "only returns the first SessionIndex of a LogoutRequest": async (sp) => {
    const request = '<p:LogoutRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-two" Version="2.0" ' +
      'IssueInstant="2026-01-01T00:00:00Z"><Issuer>https://idp.example.com/saml/metadata</Issuer><NameID>alice</NameID>' +
      "<p:SessionIndex>one</p:SessionIndex><p:SessionIndex>two</p:SessionIndex></p:LogoutRequest>";
    const query = new URLSearchParams({ SAMLRequest: deflateRawSync(request).toString("base64") }).toString();
    const { profile } = await sp.validateRedirectAsync(Object.fromEntries(new URLSearchParams(query)), query);
    assert.equal(profile.sessionIndex, "one");
  },
  "accepts by default a response that is replayed, unsolicited or for another address": async () => {
    await defaults(readFileSync(join(dir, "node-saml-post-rsa-sha256"), "utf8"));
  },
  "compresses on the HTTP-POST binding unless skipRequestCompression is set": async () => {
    const sp = serviceProvider({ id: "compressed", sp: "node-saml", options: { skipRequestCompression: undefined } });
    const { SAMLRequest } = await sp.getAuthorizeMessageAsync("", {});
    assert.match(inflateRawSync(Buffer.from(SAMLRequest, "base64")).toString(), /<samlp:AuthnRequest/);
  },
  "doesn't compress on the HTTP-Redirect binding either if skipRequestCompression is set": async () => {
    const sp = serviceProvider({ id: "uncompressed", sp: "node-saml", options: { skipRequestCompression: true } });
    const target = new URL(await sp.getLogoutUrlAsync({ nameID: "alice", sessionIndex: "one" }, "", {}));
    assert.match(Buffer.from(target.searchParams.get("SAMLRequest"), "base64").toString(), /<samlp:LogoutRequest/);
  },
  "sends AllowCreate by default, with the transient format too": async (sp) => {
    const { SAMLRequest } = await sp.getAuthorizeMessageAsync("", {});
    const request = inflateRawSync(Buffer.from(SAMLRequest, "base64")).toString();
    assert.match(request, /<samlp:NameIDPolicy[^>]*Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient"/);
    assert.match(request, /<samlp:NameIDPolicy[^>]*AllowCreate="true"/);
  },
};

for (const [name, check] of Object.entries(facts)) {
  try {
    await check(serviceProvider({ id: "facts", sp: "node-saml", options: { signatureAlgorithm: "sha256", digestAlgorithm: "sha256" } }));
    console.log(`pass node-saml ${name}`);
  } catch (err) {
    failed = true;
    console.log(`FAIL node-saml ${name}: ${err.stack}`);
  }
}

process.exit(failed ? 1 : 0);
