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

  { name: "related", tier: "Analyst+",
    description: "Pivot the knowledge graph: give any entity and get its related entities in one call. Works for actor, malware, campaign, technique, cve, vendor, cwe, sector and country. Each returned edge carries its confidence and its basis so you are never handed a guess dressed as a fact: basis=asserted (a curator or our own first-party analysis stated it), derived (two asserted edges chained), or inferred (co-reported in the corpus, never promoted); curated=true marks an asserted edge at confidence 90+. Filter by relationship, direction, minimum confidence, or band=curated for confident-only. Published relationships: uses, exploits, co_reported_with, has_weakness, mitigates, detects, enables, exploited_via, subtechnique_of, attributed_to, advises_on, claimed_victims_in, tests, reported, possibly_same_as.",
    schema: { type: "object", properties: {
      entity_type: { type: "string", description: "actor | malware | campaign | technique | cve | vendor | cwe | sector | country" },
      id: { type: "string", description: "the entity id or slug, e.g. the-gentlemen, T1055, CVE-2021-44228" },
      relationship: { type: "string", description: "optional predicate filter, e.g. uses, exploits, mitigates, detects, claimed_victims_in" },
      direction: { type: "string", enum: ["out", "in", "both"], description: "out = edges where this entity is the source (default both)" },
      band: { type: "string", enum: ["curated"], description: "curated = only confident, non-inferred edges" },
      min_confidence: { type: "number", description: "0 to 100" },
      limit: { type: "number", description: "1 to 200 (default 50)" },
      cursor: { type: "string", description: "paging token from the previous page" } }, required: ["entity_type", "id"] },
    path: (a) => `/related/${enc(a.entity_type)}/${enc(a.id)}?${qs({ rel: a.relationship, direction: a.direction, band: a.band, min_confidence: a.min_confidence, limit: a.limit, cursor: a.cursor })}` },

  { name: "vendor", tier: "Analyst+",
    description: "Everything we hold on one vendor in a single call: the CVEs it has published advisories for, its advisory feed, its patch velocity (median and p90 days to patch, how many of its CVEs were exploited before a patch existed, how many are on CISA KEV), the products its CVEs most affect, and the actors and malware that exploit the CVEs it advises on (the vendor to CVE to attacker join). Each joined edge carries its confidence and its basis, so a curated fact is never confused with a corpus inference. Pass the vendor slug, e.g. cisco, redhat or adobe.",
    schema: { type: "object", properties: { slug: { type: "string", description: "vendor slug, e.g. cisco, redhat, adobe (use /resolve or the advisories feed to find it)" } }, required: ["slug"] },
    path: (a) => `/data/vendor/${enc(a.slug)}` },

  { name: "sector", tier: "Analyst+",
    description: "Everything we hold on one industry sector in a single call: the actors and malware that claimed victims in it (from the crews' own leak-site posts, marked observed, never an assessment of intent), the ransomware groups hitting it, and the CVEs reported alongside those groups ranked KEV-first then by EPSS. Each CVE-to-group link carries its own confidence and basis; an inferred link is never served as curated. Pass the sector slug, e.g. healthcare, financial-services or manufacturing.",
    schema: { type: "object", properties: { slug: { type: "string", description: "sector slug, e.g. healthcare, manufacturing, financial-services" } }, required: ["slug"] },
    path: (a) => `/data/sector/${enc(a.slug)}` },

  { name: "actor", tier: "any",
    description: "Everything we hold on one threat actor in a single call: aliases, country and motivation, activity status, ransomware claim history (claimed victims, first and last claim, top target sectors and countries from the crew's own leak-site posts), the malware and campaigns attributed to it, the ATT&CK techniques it uses, and the CVEs it exploits. Each joined edge is marked asserted, derived or inferred with its confidence, so curated facts are never confused with corpus inferences. Duplicate actor slugs are resolved to one canonical record and reported in _dedup.",
    schema: { type: "object", properties: { slug: { type: "string", description: "actor slug, e.g. the-gentlemen or lockbit" } }, required: ["slug"] },
    path: (a) => `/data/actor/${enc(a.slug)}` },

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
    description: "Ransomware exposure by sector: which groups hit a sector, with the CVEs reported alongside each group (inferred, each with a confidence score).",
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
    description: "Enrich an IOC (ip/domain/url/hash) with confidence, attribution and licensed observations, plus a reputation summary (first and last seen, how widely it was reported, the threat types seen on it, whether it is flagged malicious) and the related actors and malware the licensed feeds tie it to. For the technique and CVE pivots, follow the related malware or actor card.",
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

  // ---- F2 "ship the join" surface (added 2026-12-03): full-text search, the graph node/compare
  //      views over the pivot engine, the CPE and infrastructure pivots, ransomware victim incidents,
  //      and the single-record dossiers (sample/advisory/event/cert). Each maps 1:1 to a live route. ----

  { name: "search", tier: "Analyst+",
    description: "One search box across the records we hold: CVEs, malware families, threat actors, ATT&CK techniques and multi-source news events. Exact ids and well-known vulnerability nicknames resolve first (so \"log4shell\" returns CVE-2021-44228 at the top), then name, alias and summary matches ranked by how widely a record is reported. Filter by type and cap the count.",
    schema: { type: "object", properties: {
      q: { type: "string", description: "what to search for, 2 to 200 characters, e.g. lockbit, log4shell, T1055" },
      type: { type: "string", enum: ["cve", "malware", "actor", "technique", "event"], description: "optional: restrict to one record kind" },
      limit: { type: "number", description: "1 to 50 (default 20)" } }, required: ["q"] },
    path: (a) => `/search?${qs({ q: a.q, type: a.type, limit: a.limit })}` },

  { name: "graph_node", tier: "Analyst+",
    description: "The depth-1 neighbourhood of any entity as a node-and-edge graph: the entity plus everything it connects to in one hop, oriented as a directed graph. Works for actor, malware, campaign, technique, cve, vendor, cwe, sector and country. Every edge carries its confidence and its basis (asserted, derived or inferred); curated=true marks an asserted edge at confidence 90 or above, so an inference is never served as a curated fact. Filter by minimum confidence or band=curated, and cap the node count.",
    schema: { type: "object", properties: {
      entity_type: { type: "string", description: "actor | malware | campaign | technique | cve | vendor | cwe | sector | country" },
      id: { type: "string", description: "the entity id or slug, e.g. lockbit, T1055, CVE-2021-44228" },
      band: { type: "string", enum: ["curated"], description: "curated = only confident, non-inferred edges" },
      min_confidence: { type: "number", description: "0 to 100" },
      limit: { type: "number", description: "max neighbours, 1 to 300 (default 100)" } }, required: ["entity_type", "id"] },
    path: (a) => `/graph/node/${enc(a.entity_type)}/${enc(a.id)}?${qs({ band: a.band, min_confidence: a.min_confidence, limit: a.limit })}` },

  { name: "graph_compare", tier: "Analyst+",
    description: "What two entities of the same type have in common in the knowledge graph: the entities both of them connect to, with an overlap score (shared count and Jaccard). Each shared neighbour keeps each side's own predicate, confidence and curated-vs-inferred basis, so a link that is curated on one side and only inferred on the other is shown as exactly that. Use it to see how close two actors, malware families or campaigns really are.",
    schema: { type: "object", properties: {
      entity_type: { type: "string", description: "actor | malware | campaign | technique | cve | vendor | cwe | sector | country" },
      a: { type: "string", description: "first entity id or slug" },
      b: { type: "string", description: "second entity id or slug" } }, required: ["entity_type", "a", "b"] },
    path: (a) => `/graph/compare/${enc(a.entity_type)}/${enc(a.a)}/${enc(a.b)}` },

  { name: "cpe", tier: "Analyst+",
    description: "The CVEs that name a given product (CPE), ranked KEV-first then by EPSS: plug a Shodan or asset-inventory hit straight into our vulnerability record. Pass a CPE 2.3 string (e.g. cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*) or a legacy 2.2 URI; matched on the CPE's vendor and product.",
    schema: { type: "object", properties: { cpe: { type: "string", description: "a CPE string, e.g. cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*" } }, required: ["cpe"] },
    // The query form is the robust entry: it carries legacy 2.2 URIs (which contain a slash) and any
    // encoding the path form cannot. ip/domain/hash keep their own tools.
    path: (a) => `/data/cpe?${qs({ cpe: a.cpe })}` },

  { name: "infra_cluster", tier: "Analyst+",
    description: "The shared-infrastructure cluster around a seed domain or ASN: other hosts that share registration (same apex) or hosting (same IP or ASN) with the seed, over our first-party command-and-control, newly-registered-domain and cohosting set. first_party_c2 marks a server our own analysis saw malware contact. Passive clustering only (shared apex or shared hosting); pass a hostname or an ASN like AS12345.",
    schema: { type: "object", properties: { seed: { type: "string", description: "a hostname or an ASN, e.g. example.com or AS12345" } }, required: ["seed"] },
    path: (a) => `/data/infra/cluster/${enc(a.seed)}` },

  { name: "ransomware_incidents", tier: "Analyst+",
    description: "Individual ransomware victim claims from the crews' own leak sites: victim, sector, country, the group that claimed it, attack and discovery dates, and whether the press corroborated it. Observed claims, never an assessment of intent. Filter by sector, group, country or a since date; paginate with page and per_page.",
    schema: { type: "object", properties: {
      sector: { type: "string", description: "e.g. healthcare, manufacturing, business-services" },
      group: { type: "string", description: "ransomware group, e.g. lockbit" },
      country: { type: "string", description: "victim country" },
      since: { type: "string", description: "ISO date, e.g. 2026-11-01" },
      page: { type: "number" }, per_page: { type: "number", description: "1 to 100 (default 50)" } } },
    path: (a) => `/data/ransomware/incidents?${qs({ sector: a.sector, group: a.group, country: a.country, since: a.since, page: a.page, per_page: a.per_page })}` },

  { name: "sample", tier: "Analyst+",
    description: "Our first-party verdict on one analysed sample by its sha256: what it is (disposition and malware family), how confident we are, file type and size, platform, and when we first and last saw it. Stated as an outcome; analysis method and tooling are deliberately not part of the record.",
    schema: { type: "object", properties: { sha256: { type: "string", description: "a sha256 hash (64 hex characters)" } }, required: ["sha256"] },
    path: (a) => `/data/sample/${enc(a.sha256)}` },

  { name: "advisory", tier: "Analyst+",
    description: "One vendor security advisory as the vendor published it: title, severity, CVSS, the CVEs it covers, affected products, publish and update dates, and links to the advisory and its mitigations. Pass the advisory id.",
    schema: { type: "object", properties: { id: { type: "string", description: "the advisory id, e.g. a vendor advisory identifier" } }, required: ["id"] },
    path: (a) => `/data/advisory/${enc(a.id)}` },

  { name: "event", tier: "Analyst+",
    description: "One multi-source news event: a story seen across multiple outlets, with how many outlets covered it, when we first saw it versus when it was first reported (our novelty lead time), and the CVEs, malware families and actors it names. Pass the event key.",
    schema: { type: "object", properties: { id: { type: "string", description: "the event key, e.g. ev_live_20749" } }, required: ["id"] },
    path: (a) => `/data/event/${enc(a.id)}` },

  { name: "cert", tier: "Analyst+",
    description: "One certificate tied to malicious use: issuer, validity window, common name and the malware family it was linked to. Look it up by sha256 fingerprint, certificate-transparency id, or domain.",
    schema: { type: "object", properties: { key: { type: "string", description: "a certificate sha256, a crt.sh id, or a domain" } }, required: ["key"] },
    path: (a) => `/data/cert/${enc(a.key)}` },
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
