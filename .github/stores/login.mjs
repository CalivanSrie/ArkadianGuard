import { createRequire } from "node:module";
import path from "node:path";
import { EXTENSION } from "./verify-release.mjs";

const load = createRequire(path.join(import.meta.dirname, "package.json"));
const { getOIDCCredential } = load("./node_modules/@vscode/vsce/out/oidc.js");
const { getTrustedPublishingToken } = load("./node_modules/ovsx/lib/trusted-publishing.js");
const { Registry } = load("./node_modules/ovsx/lib/registry.js");

const logins = {
  "Visual Studio Marketplace": () => getOIDCCredential(EXTENSION.publisher),
  "Open VSX": () => getTrustedPublishingToken(new Registry(), EXTENSION.publisher, EXTENSION.name, {}),
};
let failed = 0;
for (const [store, login] of Object.entries(logins)) {
  try {
    const pass = await login();
    if (typeof pass !== "string" || pass === "") {
      throw new Error("the store gave no pass");
    }
    console.log(`${store}: this workflow may publish ${EXTENSION.publisher}.${EXTENSION.name}. Nothing was sent.`);
  } catch (error) {
    failed += 1;
    console.log(`::error::${store}: ${error.message.replaceAll("\n", " ")}`);
  }
}
process.exit(failed === 0 ? 0 : 1);
