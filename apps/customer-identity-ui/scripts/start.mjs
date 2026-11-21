// Runtime configuration is checked before the HTTP listener is imported.
import { readConfig } from "../src/server/config/config.server.ts";
let config;
try {
  config = readConfig();
} catch {
  console.error(
    "Invalid customer UI runtime configuration. Check origins and session key sources.",
  );
  process.exit(1);
}
// Materialize the public path template without changing immutable image output.
import { materialize } from "./runtime-base.mjs";
import { pathToFileURL } from "node:url";
const output = await materialize(new URL("../.output", import.meta.url), config.basePath);
process.env.CUSTOMER_UI_ASSET_ROOT = output + "/public";
await import(pathToFileURL(output + "/server/index.mjs").href);
