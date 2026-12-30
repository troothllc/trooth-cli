#!/usr/bin/env node
// bin/semanto.mjs - `semanto <tool>` is `trooth semanto <tool>` (tracker K1, 0.23.0): one binary, one login, one key.
const sub = process.argv[2];
if ((sub === "check" || sub === "diff") && process.argv[3]?.startsWith("https://")) {
  const { runSemantoV3Subcommand } = await import("./lib/semanto-v3.mjs");
  await runSemantoV3Subcommand(sub, process.argv.slice(3));
  process.exit(0);
}
process.argv.splice(2, 0, 'semanto');
await import('./trooth.mjs');
