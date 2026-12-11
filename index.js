#!/usr/bin/env node
/**
 * Two Minute Warning MCP server (local, stdio).
 *
 * The hosted server at https://2mw.io/mcp (Streamable HTTP) is the primary way to connect; this
 * stdio variant exists for clients that cannot speak HTTP transports. Both share ONE tool catalogue:
 * 2mw-io/functions/_shared/mcp-tools.js. Edit tools there, never here.
 *
 * Rides ON TOP of the 2mw REST API: every tool call becomes an authenticated request with the
 * user's own API key, so tier / quota / entitlement enforcement happens at the API exactly as it
 * does for a direct REST caller. This server holds no data and grants no access.
 *
 * Configure (e.g. Claude Desktop claude_desktop_config.json):
 *   "2mw": {
 *     "command": "npx",
 *     "args": ["-y", "@2mw/mcp"],
 *     "env": { "TMW_API_KEY": "tmw_live_xxx" }
 *   }
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { readFileSync } from "node:fs";

// Published package: lib/mcp-tools.js (copied in by `npm pack`). Repo checkout: the shared source.
let catalogue;
try { catalogue = await import("./lib/mcp-tools.js"); }
catch { catalogue = await import("../2mw-io/functions/_shared/mcp-tools.js"); }
const { listTools, findTool, callTool } = catalogue;
const API_BASE_DEFAULT = catalogue.CLIENT_API_BASE_DEFAULT || catalogue.API_BASE_DEFAULT;

const VERSION = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version;
const argv = process.argv.slice(2);
const flag = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };

if (argv.includes("--version") || argv.includes("-v")) { console.log(VERSION); process.exit(0); }
if (argv.includes("--list-tools")) {
  for (const t of listTools()) console.log(t.name);
  process.exit(0);
}
if (argv.includes("--help") || argv.includes("-h")) {
  console.log(`@2mw/mcp ${VERSION}  Two Minute Warning MCP server (stdio)

Usage:  npx -y @2mw/mcp [--api-key KEY] [--api-base URL]
        npx -y @2mw/mcp --list-tools | --version | --help

Options:
  --api-key KEY    your 2mw API key (or set TMW_API_KEY; the flag wins)
  --api-base URL   API base (or set TMW_API_BASE; default ${API_BASE_DEFAULT})
  --list-tools     print the ${listTools().length} tool names and exit (no network)

Runs over stdio for MCP clients. Plan, quota and entitlements are enforced by the API
using your key. Hosted option (no install): https://2mw.io/mcp
Docs: https://2mw.io/docs#mcp   Keys: https://2mw.io/pricing`);
  process.exit(0);
}

const API_BASE = (flag("--api-base") || process.env.TMW_API_BASE || API_BASE_DEFAULT).replace(/\/+$/, "");
const API_KEY = flag("--api-key") || process.env.TMW_API_KEY || "";

const server = new Server(
  { name: "two-minute-warning", version: VERSION },
  { capabilities: { tools: {} } }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: listTools() }));

server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const tool = findTool(req.params.name);
  if (!tool) return { content: [{ type: "text", text: `Unknown tool: ${req.params.name}` }], isError: true };
  return callTool(tool, req.params.arguments || {}, API_KEY, API_BASE);
});

const transport = new StdioServerTransport();
await server.connect(transport);
console.error("2mw MCP server running (stdio). Base: " + API_BASE + (API_KEY ? "" : ". No API key set: tool calls will return an error until TMW_API_KEY is set."));
