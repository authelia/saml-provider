// Has node-saml check the response of the identity provider to each case, from the directory that TestInteropNodeSAML
// wrote them to. Prints a line for each case and exits non-zero if any is rejected. See README.md.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { cases, requestID, serviceProvider } from "./common.mjs";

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
  assert.equal(profile.nameIDFormat, c.expect.name_id_format);
  if (c.expect.name_id) assert.equal(profile.nameID, c.expect.name_id);

  await sp.cacheProvider.saveAsync(requestID(c), new Date().toISOString());
  await assert.rejects(sp.validatePostResponseAsync({ SAMLResponse: alter(encoded) }), /signature/i);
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

process.exit(failed ? 1 : 0);
