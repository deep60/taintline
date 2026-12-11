// Copies brand/tokens.css into each app so both import the same tokens.
// Turbopack does not resolve files outside an app's root, and widening the
// root to the whole repo would watch .venv, out/ and both node_modules.
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(here, "tokens.css"), "utf8");
const banner =
  "/* GENERATED from brand/tokens.css by brand/sync-tokens.mjs — do not edit here. */\n";

for (const app of ["console", "webpage"]) {
  // skip an app that isn't in this checkout (the marketing site lives outside the repo for now)
  if (!existsSync(join(here, "..", app, "package.json"))) continue;
  const target = join(here, "..", app, "src", "styles", "brand-tokens.css");
  mkdirSync(dirname(target), { recursive: true });
  const next = banner + source;
  let current = "";
  try {
    current = readFileSync(target, "utf8");
  } catch {}
  if (current !== next) {
    writeFileSync(target, next);
    console.log(`brand tokens -> ${app}/src/styles/brand-tokens.css`);
  }
}
