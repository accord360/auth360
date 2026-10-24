// Runtime configuration is checked before the HTTP listener is imported.
import { readConfig } from "../src/server/config/config.server.ts";
try {
  readConfig();
} catch {
  console.error(
    "Invalid customer UI runtime configuration. Check origins and session key sources.",
  );
  process.exit(1);
}
await import("../.output/server/index.mjs");
