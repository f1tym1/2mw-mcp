// Two Minute Warning MCP tool catalogue: the ONE source of truth.
//
// Used by both the hosted MCP endpoint (2mw-io/functions/mcp/index.js, Streamable HTTP on
// https://2mw.io/mcp) and the local stdio package (2mw-mcp/index.js). Every tool maps 1:1 to one
// REST route on the API. The MCP layer holds no data and grants nothing: each call is forwarded
// with the caller's own API key, so tier, quota and entitlement checks happen at the API exactly
// as they do for a direct REST caller. A key that cannot read a route gets the API's own 401/403/429.
//
// Plain-English rule for every description: say what the customer gets, never how we produce it.

export const API_BASE_DEFAULT = "https://f1tym1.com/wp-json/f1tym1/v1";

export const qs = (o) =>
  Object.entries(o || {})
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");

const enc = encodeURIComponent;

// `tier` is documentation only. The API is the real gate.
export const TOOLS = [
  { name: "whoami", tier: "any",
    description: "Show the authenticated plan: tier, quota, entitlements and prepaid balance.",
    schema: { type: "object", properties: {} },
    path: () => "/data/whoami" },

  { name: "exploited", tier: "Analyst+",
    description: "The CVEs worth patching right now, ranked. Each CVE gets a priority score built from EPSS, CISA KEV, in-the-wild activity, 7-day EPSS movement, how many sources are covering it, and whether a public exploit is available. This is the 'patch what is actually being exploited' feed, not the next 2,000 CVEs by CVSS. Filter by CVE, minimum EPSS, KEV-only, or minimum priority; order by priority (default), epss, or poc.",
    schema: { type: "object", properties: {
      cve: { type: "string", description: "e.g. CVE-2021-44228" },
      min_epss: { type: "number", description: "only CVEs with EPSS >= this (0 to 1)" },
      kev: { type: "boolean", description: "only CISA KEV-listed CVEs" },
      min_priority: { type: "number", description: "only CVEs with priority_score >= this" },
      order: { type: "string", description: "priority | epss | poc" } } },
    path: (a) => `/data/exploited?${qs({ cve: a.cve, min_epss: a.min_epss, kev: a.kev ? 1 : undefined, min_priority: a.min_priority, order: a.order, per_page: a.cve ? undefined : 25 })}` },

  { name: "cve_full", tier: "Analyst+",
    description: "Everything we hold on one CVE in a single call: scores (CVSS, EPSS and its movement), exploitation status (KEV, in-the-wild, exploit availability, first-party confirmation), affected products and version ranges, patch timeline, the malware, actors and campaigns that use it, ATT&CK techniques, detection coverage, and source provenance.",
    schema: { type: "object", properties: { cve: { type: "string", description: "e.g. CVE-2024-3094" } }, required: ["cve"] },
    path: (a) => `/data/cve/${enc(a.cve)}/full` },

  { name: "compare", tier: "Analyst+",
    description: "Check a 'we beat vendor X' claim in one call: our record for an entity plus the list of per-record fields that vendor publicly documents for that entity type, each marked present_in_ours (true, false or partial) with the path into our record, a summary (fields_theirs, fields_ours_present, overlap_ratio) and ours_only (sections we carry that the vendor's record lacks). Field names only; vendor values are never asserted. Vendors: tidal, vulncheck, pulsedive, vulners, feedly, greynoise, recordedfuture, malpedia. Types: cve, actor, malware, technique (not every vendor publishes every type; the API says which).",
    schema: { type: "object", properties: {
      vendor: { type: "string", enum: ["tidal", "vulncheck", "pulsedive", "vulners", "feedly", "greynoise", "recordedfuture", "malpedia"], description: "vendor to compare against" },
      type: { type: "string", enum: ["cve", "actor", "malware", "technique"], description: "record kind" },
      id: { type: "string", description: "CVE id, actor or malware slug, or ATT&CK technique id, e.g. CVE-2021-44228" } }, required: ["vendor", "type", "id"] },
    path: (a) => `/compare/${enc(a.vendor)}/${enc(a.type)}/${enc(a.id)}` },

  { name: "exploitation_evidence", tier: "Analyst+",
    description: "Graded exploitation evidence for a CVE, strongest first: confirmed by our own first-party analysis, then confirmed by CISA KEV or in-the-wild reporting, then carried by a known exploit kit, then a public exploit exists, then scored only. Every item is source- and licence-tagged.",
    schema: { type: "object", properties: { cve: { type: "string", description: "e.g. CVE-2021-44228" }, evidence: { type: "string", description: "optional filter: observed|confirmed|static|poc_available" } }, required: [] },
    path: (a) => `/data/cve-exploitation-evidence?${qs({ cve: a.cve, evidence: a.evidence, per_page: a.cve ? undefined : 20 })}` },

  { name: "observed_exploit", tier: "Business+",
    description: "CVEs where our own first-party analysis confirmed a real sample exploiting the flaw (asserted, not inferred from a score). Optionally filter by CVE or sample hash.",
    schema: { type: "object", properties: { cve: { type: "string" }, sha256: { type: "string" } } },
    path: (a) => `/data/intel/observed-exploit?${qs({ cve: a.cve, sha256: a.sha256 })}` },

  { name: "exploit_timing", tier: "Analyst+",
    description: "Exploit-before-patch timing and exposure window for CVEs (first exploit date vs patch date).",
    schema: { type: "object", properties: { cve: { type: "string" }, order: { type: "string" } } },
    path: (a) => (a.cve ? `/data/exploit-timing/${enc(a.cve)}` : `/data/exploit-timing?${qs({ order: a.order, per_page: 20 })}`) },

  { name: "detection_coverage", tier: "Analyst+",
    description: "Which Sigma rules actually detect a CVE, or the absence of any (your detection blind spots).",
    schema: { type: "object", properties: { cve: { type: "string" } } },
    path: (a) => (a.cve ? `/data/detection-coverage/${enc(a.cve)}` : `/data/detection-coverage?per_page=20`) },

  { name: "technique", tier: "Analyst+",
    description: "Resolve a MITRE ATT&CK technique and pivot the OTHER way: the malware, actors, campaigns and CVEs that use or enable it, plus defensive coverage (detections, mitigations, atomic tests). Pass id for one technique, or filter the list by tactic.",
    schema: { type: "object", properties: { id: { type: "string", description: "e.g. T1562 or T1055.001" }, tactic: { type: "string", description: "e.g. defense-evasion" } } },
    path: (a) => a.id ? `/data/technique/${enc(a.id)}` : `/data/technique?${qs({ tactic: a.tactic, per_page: 50 })}` },

  { name: "technique_coverage", tier: "Analyst+",
    description: "Everything we hold for one MITRE ATT&CK technique in a single call: the technique record, the actors, malware and campaigns asserted to use it, the CVEs mapped to it, detection content counts by type (Sigma rules by level and log source, first-party lab capability prevalence, family signature rule count), ATT&CK and D3FEND mitigations, Atomic Red Team test coverage, and a procedures section: for each actor, malware or campaign edge, the procedure text and the public report it came from, so you can check the sighting source yourself. Empty sections are the gaps.",
    schema: { type: "object", properties: { id: { type: "string", description: "e.g. T1055 or T1055.001" } }, required: ["id"] },
    path: (a) => `/data/technique/${enc(a.id)}/coverage` },

  { name: "weaponization_graph", tier: "Analyst+",
    description: "Traverse the weaponization graph from a malware family, actor or campaign: CVE -> malware -> actor -> campaign.",
    schema: { type: "object", properties: { type: { type: "string", enum: ["malware", "actor", "campaign"] }, slug: { type: "string" } }, required: ["type", "slug"] },
    path: (a) => `/graph/${enc(a.type)}/${enc(a.slug)}` },

  { name: "patch_velocity", tier: "Analyst+",
    description: "How fast a vendor ships fixes: median/p90 days-to-patch, CVEs exploited before a patch existed.",
    schema: { type: "object", properties: { vendor: { type: "string" } } },
    path: (a) => `/data/patch-velocity?${qs({ vendor: a.vendor, per_page: 20 })}` },

  { name: "ransomware_sector", tier: "Analyst+",
    description: "Ransomware exposure by sector: which groups hit a sector, joined to the CVEs they use.",
    schema: { type: "object", properties: { sector: { type: "string" }, actor: { type: "string" } } },
    path: (a) => `/data/ransomware/sector-exposure?${qs({ sector: a.sector, actor: a.actor, per_page: 20 })}` },

  { name: "lab_unique_c2", tier: "Business+",
    description: "Command-and-control infrastructure our first-party analysis surfaced that the public IOC feeds do NOT carry (status=lab_unique), or the set both we and a public feed agree on (corroborated).",
    schema: { type: "object", properties: { status: { type: "string", enum: ["lab_unique", "corroborated"] }, kind: { type: "string" } } },
    path: (a) => `/data/intel/ioc-overlap?${qs({ status: a.status || "lab_unique", kind: a.kind, per_page: 20 })}` },

  { name: "first_party_c2", tier: "Business+",
    description: "C2 domains real samples beaconed to during our own first-party analysis, filtered for noise: confirmed (also present in the extracted malware configuration) or corroborated (also present in a licence-cleared threat feed). Behavioral complement to the config and overlap feeds. Filter by confidence, minimum samples, or a specific domain; order by samples or recency.",
    schema: { type: "object", properties: {
      confidence: { type: "string", enum: ["confirmed", "corroborated"] },
      domain: { type: "string" }, min_samples: { type: "number" },
      order: { type: "string", description: "samples | recent" } } },
    path: (a) => `/data/intel/c2?${qs({ confidence: a.confidence, domain: a.domain, min_samples: a.min_samples, order: a.order, per_page: 50 })}` },

  { name: "malware_lab", tier: "Business+",
    description: "Our first-party analysis results grouped per malware family: samples analysed, configurations extracted, distinct C2 indicators, capabilities seen, and the CVEs its samples exploit, resolved to the curated malware entity where one exists. Pass family for one family's dossier, or filter the list by curated malware slug, minimum samples/CVEs; order by samples, cves, config, or c2.",
    schema: { type: "object", properties: {
      family: { type: "string", description: "family name, e.g. formbook" },
      malware: { type: "string", description: "curated malware slug" },
      min_samples: { type: "number" }, min_cves: { type: "number" },
      order: { type: "string", description: "samples | cves | config | c2" } } },
    path: (a) => a.family
      ? `/data/intel/malware-lab/${enc(a.family)}`
      : `/data/intel/malware-lab?${qs({ malware: a.malware, min_samples: a.min_samples, min_cves: a.min_cves, order: a.order, per_page: 25 })}` },

  { name: "ioc_lookup", tier: "Analyst+",
    description: "Enrich an IOC (ip/domain/url/hash) with confidence, attribution and licensed observations.",
    schema: { type: "object", properties: { value: { type: "string" } }, required: ["value"] },
    // URL indicators go as a query parameter: the path form cannot carry encoded slashes (404 at the
    // origin's web server, 2026-11-30). ip/domain/hash keep the path form.
    path: (a) => /[\/?#%]/.test(String(a.value || "")) ? `/data/ioc?${qs({ value: a.value })}` : `/data/ioc/${enc(a.value)}` },

  { name: "phishing_nrd", tier: "Business+",
    description: "Newly-registered domains our model flags as high-risk phishing, corroborated by an independent licence-cleared threat feed. Each carries our phishing_score and the date we flagged it. Filter by minimum score, a specific domain, or flagged-since date; order by score or recency.",
    schema: { type: "object", properties: {
      min_score: { type: "number", description: "0 to 1" }, domain: { type: "string" },
      since: { type: "string", description: "ISO date, e.g. 2026-11-01" },
      order: { type: "string", description: "score | recent" } } },
    path: (a) => `/data/intel/phishing-nrd?${qs({ min_score: a.min_score, domain: a.domain, since: a.since, order: a.order, per_page: 50 })}` },

  { name: "typosquats", tier: "Team+",
    description: "Certificate-backed typosquat domains impersonating a brand provisioned to your account.",
    schema: { type: "object", properties: { brand: { type: "string" } }, required: ["brand"] },
    path: (a) => `/data/brand/${enc(a.brand)}/typosquats` },

  { name: "deltas", tier: "Team+",
    description: "What's new since a timestamp: new CVEs, ransomware claims and news events.",
    schema: { type: "object", properties: { since: { type: "string", description: "ISO8601, e.g. 2026-11-01" }, types: { type: "string", description: "csv: cve,ransomware,news" } }, required: ["since"] },
    path: (a) => `/data/deltas?${qs({ since: a.since, types: a.types })}` },
];

export function listTools() {
  return TOOLS.map((t) => ({ name: t.name, description: `${t.description} [${t.tier}]`, inputSchema: t.schema }));
}

export function findTool(name) {
  return TOOLS.find((t) => t.name === name) || null;
}

// Forward one tool call to the API with the caller's key. Returns an MCP tool result
// ({content, isError}). Never throws: the API's own refusals are passed through as text.
export async function callTool(tool, args, apiKey, apiBase = API_BASE_DEFAULT, fetchImpl = fetch) {
  if (!apiKey) {
    return { content: [{ type: "text", text: "No API key. Send your 2mw.io key as `Authorization: Bearer tmw_live_...` (or set TMW_API_KEY for the local server). Get a key at https://2mw.io/pricing" }], isError: true };
  }
  let path;
  try { path = tool.path(args || {}); }
  catch (e) { return { content: [{ type: "text", text: `Bad arguments: ${e.message || e}` }], isError: true }; }

  const url = apiBase.replace(/\/+$/, "") + path;
  let res, text;
  try {
    res = await fetchImpl(url, { headers: { Authorization: `Bearer ${apiKey}`, Accept: "application/json" }, cache: "no-store" });
    text = await res.text();
  } catch (e) {
    return { content: [{ type: "text", text: `Upstream unreachable: ${e.message || e}` }], isError: true };
  }
  let body;
  try { body = JSON.parse(text); } catch { body = text; }
  if (!res.ok) {
    const msg = (body && body.message) || res.statusText || "";
    let hint;
    if (res.status === 401) hint = "Unauthorized: the API key is missing, invalid or revoked.";
    else if (res.status === 403) hint = "Not included in your plan. Upgrade at https://2mw.io/pricing.";
    else if (res.status === 429) hint = "Rate limit reached for your plan.";
    else if (res.status === 404) hint = "Not found.";
    else hint = `API error ${res.status}.`;
    return { content: [{ type: "text", text: `${hint} (${res.status}${msg ? ": " + msg : ""})` }], isError: true };
  }
  return { content: [{ type: "text", text: typeof body === "string" ? body : JSON.stringify(body, null, 2) }] };
}
