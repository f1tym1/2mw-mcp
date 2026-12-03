// Copies the ONE shared tool catalogue into the package so the published tarball is self-contained.
// Runs automatically on `npm pack` / `npm publish` (prepack). Never edit lib/mcp-tools.js by hand.
import { copyFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
const here = dirname(fileURLToPath(import.meta.url));
const src = resolve(here, "../../2mw-io/functions/_shared/mcp-tools.js");
const dst = resolve(here, "../lib/mcp-tools.js");
if (!existsSync(src)) { console.error("sync-catalogue: source catalogue not found: " + src); process.exit(1); }
mkdirSync(dirname(dst), { recursive: true });
copyFileSync(src, dst);
console.error("sync-catalogue: copied catalogue to lib/mcp-tools.js");
