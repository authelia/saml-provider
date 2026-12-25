// Writes the metadata and the requests that node-saml makes for each case. See README.md.
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { LOGOUT_REQUEST, cases, cert, here, readLogoutRequest, serviceProvider } from "./common.mjs";

const files = new Map();

for (const c of cases) {
  const sp = serviceProvider(c);
  const relayState = c.relay_state ?? "";

  files.set(
    `metadata/${c.sp}.xml`,
    serviceProvider({ ...c, id: c.sp }).generateServiceProviderMetadata(c.sp === "node-saml-encryption" ? cert("sp-rsa") : null, cert("sp-rsa")),
  );

  switch (c.binding) {
    case "redirect-signed":
      files.set(`requests/${c.id}.query`, new URL(await sp.getAuthorizeUrlAsync(relayState, {})).search.slice(1));
      break;
    case "post-signed":
      files.set(`requests/${c.id}.form`, new URLSearchParams(await sp.getAuthorizeMessageAsync(relayState, {})).toString());
      break;
    case "logout-redirect-signed": {
      const user = {
        nameID: "alice@example.com",
        nameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        sessionIndex: "index-one",
      };
      files.set(`requests/${c.id}.query`, new URL(await sp.getLogoutUrlAsync(user, relayState, {})).search.slice(1));
      break;
    }
    default:
      throw new Error(`${c.id}: unknown binding ${c.binding}`);
  }
}

// The answer to the LogoutRequest of the identity provider, once there is one.
if (existsSync(new URL(LOGOUT_REQUEST, here))) {
  const sp = serviceProvider({ id: "node-saml-logout-response", sp: "node-saml", options: { signatureAlgorithm: "sha256", digestAlgorithm: "sha256" } });
  const request = readLogoutRequest();
  const { profile } = await sp.validatePostRequestAsync(request);
  const url = await sp.getLogoutResponseUrlAsync(profile, request.RelayState, {}, true);
  files.set("requests/node-saml-logout-response.query", new URL(url).search.slice(1));
}

for (const dir of ["metadata", "requests"]) {
  rmSync(new URL(dir, here), { recursive: true, force: true });
  mkdirSync(new URL(dir, here));
}

for (const [name, data] of files) writeFileSync(new URL(name, here), data);
