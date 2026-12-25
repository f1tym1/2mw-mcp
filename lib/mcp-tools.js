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
// Default base for the published stdio client. It goes through the public front door, which sends each
// path to whichever backend serves it. The address above only serves part of the catalogue directly.
export const CLIENT_API_BASE_DEFAULT = "https://2mw.io";
// Stamped on every API call so the server can run a deprecation window for old clients.
// KEEP IN LOCKSTEP WITH package.json version at release (sync-catalogue / the release bump).
export const CLIENT_VERSION = "0.1.18";

export const qs = (o) =>
  Object.entries(o || {})
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");

const enc = encodeURIComponent;

// `tier` is documentation only. The API is the real gate. Labels use the API reference vocabulary
// (Community+, Analyst+, Team+, Data Feed+, OEM); every tool needs a key, so a keyless route reads Community+.
export const TOOLS = [
  { name: "whoami", tier: "Community+",
    description: "Show the authenticated plan: tier, quota, entitlements and prepaid balance.",
    schema: { type: "object", properties: {} },
    path: () => "/data/whoami" },

  { name: "exploited", tier: "Analyst+",
    description: "The CVEs worth patching right now, ranked. Each CVE gets a priority score built from EPSS, CISA KEV, in-the-wild activity, 7-day EPSS movement, how many sources are covering it, and whether a public exploit is available. This is the 'patch what is actually being exploited' feed, not the next 2,000 CVEs by CVSS. Each CVE also says whether our own lab ran exploit code for it and confirmed it works: lab_poc_confirmed, lab_poc_confirmed_at, lab_poc_method_class (live_target or version_differential) and lab_pocs_confirmed out of lab_pocs_tested. False with a tested count of 0 means we have not tested it, not that it is safe. signal_basis says why a CVE is on the list: confirmed_exploited (exploitation is confirmed) or early_unconfirmed (early attention or public exploit code, not confirmed exploitation). Filter by CVE, minimum EPSS, KEV-only, or minimum priority; order by priority (default), epss, or poc.",
    schema: { type: "object", properties: {
      cve: { type: "string", description: "e.g. CVE-2021-44228" },
      min_epss: { type: "number", description: "only CVEs with EPSS >= this (0 to 1)" },
      kev: { type: "boolean", description: "only CISA KEV-listed CVEs" },
      min_priority: { type: "number", description: "only CVEs with priority_score >= this" },
      order: { type: "string", description: "priority | epss | poc" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 25 here)" } } },
    path: (a) => `/data/exploited?${qs({ cve: a.cve, min_epss: a.min_epss, kev: a.kev ? 1 : undefined, min_priority: a.min_priority, order: a.order, page: a.page, per_page: a.per_page || (a.cve ? undefined : 25) })}` },

  { name: "cve_full", tier: "Analyst+",
    description: "Everything we hold on one CVE in a single call: scores (CVSS, EPSS and its movement), exploitation status (KEV, in-the-wild, exploit availability, first-party confirmation, and whether our own lab reproduced the exploit), affected products and version ranges, patch timeline, the malware, actors and campaigns that use it, ATT&CK techniques, detection coverage, and source provenance.",
    schema: { type: "object", properties: { cve: { type: "string", description: "e.g. CVE-2024-3094" } }, required: ["cve"] },
    path: (a) => `/data/cve/${enc(a.cve)}/full` },

  { name: "related", tier: "Analyst+",
    description: "Pivot the knowledge graph: give any entity and get its related entities in one call. Works for actor, malware, campaign, technique, cve, vendor, cwe, sector and country. Each returned edge carries its confidence and its basis so you are never handed a guess dressed as a fact: basis=asserted (a curator or our own first-party analysis stated it), derived (two asserted edges chained), or inferred (something we inferred from what we observed, such as co-reports in the corpus or two leak sites posting the same victims; never promoted); curated=true marks an asserted edge at confidence 90+. Filter by relationship, direction, minimum confidence, or band=curated for confident-only. Published relationships: uses, exploits, co_reported_with, has_weakness, mitigates, detects, enables, exploited_via, subtechnique_of, attributed_to, advises_on, claimed_victims_in, tests, reported, possibly_same_as, reposted_victims_of. Between ransomware crews, possibly_same_as means two leak-site names posted the same victims (one operation under two names, or a rebrand) and reposted_victims_of means a leak site posted victims another crew had claimed first; both are inferred and carry the shared-victim counts and dates in evidence.",
    schema: { type: "object", properties: {
      entity_type: { type: "string", description: "actor | malware | campaign | technique | cve | vendor | cwe | sector | country" },
      id: { type: "string", description: "the entity id or slug, e.g. the-gentlemen, T1055, CVE-2021-44228" },
      relationship: { type: "string", description: "optional predicate filter, e.g. uses, exploits, mitigates, detects, claimed_victims_in, possibly_same_as, reposted_victims_of" },
      direction: { type: "string", enum: ["out", "in", "both"], description: "out = edges where this entity is the source (default both)" },
      band: { type: "string", enum: ["curated"], description: "curated = only confident, non-inferred edges" },
      min_confidence: { type: "number", description: "0 to 100" },
      limit: { type: "number", description: "1 to 200 (default 50)" },
      cursor: { type: "string", description: "paging token from the previous page" } }, required: ["entity_type", "id"] },
    path: (a) => `/related/${enc(a.entity_type)}/${enc(a.id)}?${qs({ rel: a.relationship, direction: a.direction, band: a.band, min_confidence: a.min_confidence, limit: a.limit, cursor: a.cursor })}` },

  { name: "vendor", tier: "Analyst+",
    description: "Everything we hold on one vendor in a single call: the CVEs it has published advisories for, its advisory feed, its patch velocity (median and p90 days to patch, how many of its CVEs have a first exploit date earlier than the first fix date on record, how many are on CISA KEV), the products its CVEs most affect, and the actors and malware that exploit the CVEs it advises on (the vendor to CVE to attacker join). Each joined edge carries its confidence and its basis, so a curated fact is never confused with a corpus inference. Pass the vendor slug, e.g. cisco, redhat or adobe.",
    schema: { type: "object", properties: { slug: { type: "string", description: "vendor slug, e.g. cisco, redhat, adobe (use /resolve or the advisories feed to find it)" } }, required: ["slug"] },
    path: (a) => `/data/vendor/${enc(a.slug)}` },

  { name: "sector", tier: "Analyst+",
    description: "Everything we hold on one industry sector in a single call: the actors and malware that claimed victims in it (from the crews' own leak-site posts, marked observed, never an assessment of intent), the ransomware groups hitting it, and the CVEs reported alongside those groups ranked KEV-first then by EPSS. Each CVE-to-group link carries its own confidence and basis; an inferred link is never served as curated. Pass the sector slug, e.g. healthcare, financial-services or manufacturing.",
    schema: { type: "object", properties: { slug: { type: "string", description: "sector slug, e.g. healthcare, manufacturing, financial-services" } }, required: ["slug"] },
    path: (a) => `/data/sector/${enc(a.slug)}` },

  { name: "actor", tier: "Community+",
    description: "Everything we hold on one threat actor in a single call: aliases, country and motivation, activity status, ransomware claim history (claimed victims, first and last claim, top target sectors and countries from the crew's own leak-site posts), the malware and campaigns attributed to it, the ATT&CK techniques it uses, the CVEs it exploits, and related_actors: other crews tied to it (the same leak operation under another name, a rebrand, or a leak site reposting another crew's earlier victims), each inferred with its confidence and the measured victim overlap (shared victims, dates, median lag). Each joined edge is marked asserted, derived or inferred with its confidence, so curated facts are never confused with corpus inferences. Duplicate actor slugs are resolved to one canonical record and reported in _dedup.",
    schema: { type: "object", properties: { slug: { type: "string", description: "actor slug, e.g. the-gentlemen or lockbit" } }, required: ["slug"] },
    path: (a) => `/data/actor/${enc(a.slug)}` },

  { name: "compare", tier: "Analyst+",
    description: "Check a 'we beat vendor X' claim in one call: our record for an entity plus the list of per-record fields that vendor publicly documents for that entity type, each marked present_in_ours (true, false or partial) with the path into our record, a summary (fields_theirs, fields_ours_present, overlap_ratio) and ours_only (sections we carry that the vendor's record lacks). Field names only; vendor values are never asserted. Vendors: tidal, vulncheck, pulsedive, vulners, feedly, greynoise, recordedfuture, malpedia. Types: cve, actor, malware, technique (not every vendor publishes every type). Call with no arguments to list which vendors and record types can be compared.",
    schema: { type: "object", properties: {
      vendor: { type: "string", enum: ["tidal", "vulncheck", "pulsedive", "vulners", "feedly", "greynoise", "recordedfuture", "malpedia"], description: "vendor to compare against" },
      type: { type: "string", enum: ["cve", "actor", "malware", "technique"], description: "record kind" },
      id: { type: "string", description: "CVE id, actor or malware slug, or ATT&CK technique id, e.g. CVE-2021-44228" } } },
    // All three omitted = the index of comparable vendors and record types (GET /compare).
    path: (a) => (a.vendor || a.type || a.id) ? `/compare/${enc(a.vendor)}/${enc(a.type)}/${enc(a.id)}` : "/compare" },

  { name: "exploitation_evidence", tier: "Analyst+",
    description: "Graded exploitation evidence for a CVE, strongest first: observed (a sample exploited it during our own analysis), reproduced (our own lab reran the exploit and it worked), confirmed (CISA KEV or in-the-wild reporting), static (carried by analysed malware), poc_available (a public exploit exists), scored (EPSS only). Every item is source- and licence-tagged. lab_poc_confirmed (with lab_poc_confirmed_at) says our own lab ran exploit code for the CVE and confirmed it works; when true the grade is reproduced (or observed if stronger) and evidence_sources also lists 'first-party lab (exploit reproduced)'.",
    schema: { type: "object", properties: {
      cve: { type: "string", description: "e.g. CVE-2021-44228" },
      evidence: { type: "string", enum: ["observed", "reproduced", "confirmed", "static", "poc_available", "scored"], description: "optional grade filter" },
      min_epss: { type: "number", description: "EPSS score floor, 0 to 1" },
      order: { type: "string", description: "sort order; default highest EPSS first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 20 here)" } } },
    path: (a) => `/data/cve-exploitation-evidence?${qs({ cve: a.cve, evidence: a.evidence, min_epss: a.min_epss, order: a.order, page: a.page, per_page: a.per_page || (a.cve ? undefined : 20) })}` },

  { name: "exploit_fields", tier: "Analyst+",
    description: "Per-CVE exploit fields and a maturity grade. For a CVE we hold a proof-of-concept for, have run in our lab, or that an outside source shows a public exploit or real attacks for: payload class (what the exploit does), the protocol and port it uses, whether it needs credentials, whether it calls back out, whether it is a working exploit or only a checker, how many independent sources we hold, the technique markers seen in the code, EPSS as a band, and a maturity grade with its basis in plain words ('confirmed by a test run in our lab', 'a public exploit-framework module exists', 'a public exploit is listed in an exploit database', 'exploited in the wild', or 'read from exploit code, not run'). A repository that is only the affected product's own source code is not counted as an exploit. The literal request path and parameters, and all detection rules, are not included. Pass cve for one CVE, or filter a list.",
    schema: { type: "object", properties: {
      cve: { type: "string", description: "e.g. CVE-2021-44228" },
      maturity: { type: "string", enum: ["works_default_target", "works_needs_config_or_creds", "needs_config_or_creds", "unreliable", "weaponized", "public_exploit", "exploited", "checker_only", "static_poc_only", "static_unknown"], description: "optional maturity filter" },
      payload_class: { type: "string", enum: ["injection", "command_execution", "file_read", "file_write", "deserialization", "auth_bypass", "memory_corruption", "denial_of_service"], description: "optional payload class filter" },
      exploit_kind: { type: "string", enum: ["working_exploit", "scanner_checker"], description: "optional: a working exploit or a checker" },
      epss_band: { type: "string", enum: ["high", "moderate", "low"], description: "optional EPSS band filter" },
      min_confidence: { type: "number", description: "confidence floor, 0 to 1" },
      lab_reproduced: { type: "boolean", description: "list only: CVEs our own lab reran and reproduced" },
      order: { type: "string", description: "sort order; default highest confidence first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 20 here)" } } },
    path: (a) => `/data/cve-exploit-intel?${qs({ cve: a.cve, maturity: a.maturity, payload_class: a.payload_class, exploit_kind: a.exploit_kind, epss_band: a.epss_band, min_confidence: a.min_confidence, lab_reproduced: a.lab_reproduced ? 1 : undefined, order: a.order, page: a.page, per_page: a.per_page || (a.cve ? undefined : 20) })}` },

  { name: "observed_exploit", tier: "Analyst+",
    description: "CVEs where our own first-party analysis confirmed a real sample exploiting the flaw (asserted, not inferred from a score). Optionally filter by CVE or sample hash.",
    schema: { type: "object", properties: {
      cve: { type: "string", description: "a CVE id" },
      sha256: { type: "string", description: "a sample sha256" },
      order: { type: "string", description: "sort order; default most recently observed first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/observed-exploit?${qs({ cve: a.cve, sha256: a.sha256, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "exploit_timing", tier: "Analyst+",
    description: "Exploit-before-patch timing for CVEs: the first exploit date on record against the first fix date on record, and the gap in days (exposure window). A recorded fix date can be later than the vendor's own fix. Pass cve for one CVE, or list CVEs filtered by exploit date before fix date, KEV-only or an EPSS-percentile floor.",
    schema: { type: "object", properties: {
      cve: { type: "string", description: "one CVE id" },
      exploit_before_patch: { type: "boolean", description: "list only: CVEs whose first exploit date is earlier than the first fix date on record" },
      kev: { type: "boolean", description: "list only: CISA KEV-listed CVEs" },
      min_epss_pctl: { type: "number", description: "list only: EPSS percentile floor" },
      order: { type: "string", description: "list only: sort order; default highest EPSS percentile first" },
      page: { type: "number", description: "list only: 1-indexed page (default 1)" },
      per_page: { type: "number", description: "list only: results per page, max 100 (default 20 here)" } } },
    path: (a) => (a.cve ? `/data/exploit-timing/${enc(a.cve)}` : `/data/exploit-timing?${qs({ exploit_before_patch: a.exploit_before_patch ? 1 : undefined, kev: a.kev ? 1 : undefined, min_epss_pctl: a.min_epss_pctl, order: a.order, page: a.page, per_page: a.per_page || 20 })}`) },

  { name: "detection_coverage", tier: "Analyst+",
    description: "Which Sigma rules actually detect a CVE, or the absence of any (your detection blind spots). Pass cve for one CVE, or list CVEs by rule count.",
    schema: { type: "object", properties: {
      cve: { type: "string", description: "one CVE id" },
      has_asserted: { type: "boolean", description: "list only: CVEs with an asserted (not inferred) technique mapping" },
      order: { type: "string", description: "list only: sort order; default most direct rules first" },
      page: { type: "number", description: "list only: 1-indexed page (default 1)" },
      per_page: { type: "number", description: "list only: results per page, max 100 (default 20 here)" } } },
    path: (a) => (a.cve ? `/data/detection-coverage/${enc(a.cve)}` : `/data/detection-coverage?${qs({ has_asserted: a.has_asserted ? 1 : undefined, order: a.order, page: a.page, per_page: a.per_page || 20 })}`) },

  { name: "technique", tier: "Analyst+",
    description: "Resolve a MITRE ATT&CK technique and pivot the OTHER way: the malware, actors, campaigns and CVEs that use or enable it, plus defensive coverage (detections, mitigations, atomic tests). Pass id for one technique, or filter the list by tactic.",
    schema: { type: "object", properties: {
      id: { type: "string", description: "e.g. T1562 or T1055.001" },
      tactic: { type: "string", description: "list only: e.g. defense-evasion" },
      per_page: { type: "number", description: "list only: results, max 100 (default 50)" } } },
    path: (a) => a.id ? `/data/technique/${enc(a.id)}` : `/data/technique?${qs({ tactic: a.tactic, per_page: a.per_page || 50 })}` },

  { name: "technique_coverage", tier: "Analyst+",
    description: "Everything we hold for one MITRE ATT&CK technique in a single call: the technique record, the actors, malware and campaigns asserted to use it, the CVEs mapped to it, detection content counts by type (Sigma rules by level and log source, first-party lab capability prevalence, family signature rule count), ATT&CK and D3FEND mitigations, Atomic Red Team test coverage, and a procedures section: for each actor, malware or campaign edge, the procedure text and the public report it came from, so you can check the sighting source yourself. Empty sections are the gaps.",
    schema: { type: "object", properties: { id: { type: "string", description: "e.g. T1055 or T1055.001" } }, required: ["id"] },
    path: (a) => `/data/technique/${enc(a.id)}/coverage` },

  { name: "technique_sightings", tier: "Analyst+",
    description: "The actors and malware families seen using one MITRE ATT&CK technique across published security reporting (news coverage, vendor research and government advisories). Each pairing carries how many published reports back it (republished copies of one story can count more than once), when it was first and last seen, and a tier that ranks how strong the evidence is: tier is ultra or high, and confidence is a fixed score for that tier (ultra 90, high 85) for sorting and filtering. Only ultra and high are served: a claim backed by a single report that is not top-graded is held back until a second report arrives. timing says whether a second publisher has reported the same thing on another day (repeated), or not yet (early when first reported in the last 7 days, otherwise single_source). confidence is not a measured accuracy rate; the measured accuracy of each tier is published on the coverage page. The answer also has lab_observed: malware families whose samples showed this technique when our own lab ran them (samples out of samples_run). That is first-party evidence, listed apart from the report-derived entities, with no tier. Pass an ATT&CK technique id.",
    schema: { type: "object", properties: { id: { type: "string", description: "an ATT&CK technique id, e.g. T1059 or T1059.001" } }, required: ["id"] },
    path: (a) => `/data/technique-coverage/technique/${enc(a.id)}` },

  { name: "entity_technique_sightings", tier: "Analyst+",
    description: "The MITRE ATT&CK techniques one actor or malware family is seen using across published security reporting (news coverage, vendor research and government advisories). Each technique carries how many published reports back it (republished copies of one story can count more than once), when it was first and last seen, and a tier that ranks how strong the evidence is: tier is ultra or high, and confidence is a fixed score for that tier (ultra 90, high 85) for sorting and filtering. Only ultra and high are served: a claim backed by a single report that is not top-graded is held back until a second report arrives. timing says whether a second publisher has reported the same thing on another day (repeated), or not yet (early when first reported in the last 7 days, otherwise single_source). confidence is not a measured accuracy rate; the measured accuracy of each tier is published on the coverage page. For a malware family the answer also has lab_observed: techniques seen when our own lab ran its samples (samples out of samples_run). That is first-party evidence, listed apart from the report-derived techniques, with no tier; a family can have lab_observed entries and no reported techniques. Pass kind (actor or malware) and the entity slug.",
    schema: { type: "object", properties: { kind: { type: "string", enum: ["actor", "malware"], description: "actor or malware" }, id: { type: "string", description: "the entity slug, e.g. mirai or lazarus-group" } }, required: ["kind", "id"] },
    path: (a) => `/data/technique-coverage/${enc(a.kind)}/${enc(a.id)}` },

  { name: "weaponization_graph", tier: "Analyst+",
    description: "Traverse the weaponization graph from a malware family, actor or campaign: CVE -> malware -> actor -> campaign.",
    schema: { type: "object", properties: { type: { type: "string", enum: ["malware", "actor", "campaign"] }, slug: { type: "string" } }, required: ["type", "slug"] },
    path: (a) => `/graph/${enc(a.type)}/${enc(a.slug)}` },

  { name: "patch_velocity", tier: "Analyst+",
    description: "How fast a vendor ships fixes: median and p90 days to patch, how many of its CVEs have a first exploit date earlier than the first fix date on record, and how many are on CISA KEV. Pass vendor for one vendor, or omit it to list vendors (filter by minimum CVE count).",
    schema: { type: "object", properties: {
      vendor: { type: "string", description: "a vendor name, e.g. cisco; omit to list every vendor" },
      min_cves: { type: "number", description: "list only: vendors with at least this many CVEs" },
      order: { type: "string", description: "list only: sort order; default most CVEs first" },
      page: { type: "number", description: "list only: 1-indexed page (default 1)" },
      per_page: { type: "number", description: "list only: results per page, max 100 (default 20 here)" } } },
    path: (a) => (a.vendor
      ? `/data/patch-velocity/${enc(String(a.vendor).trim())}`
      : `/data/patch-velocity?${qs({ min_cves: a.min_cves, order: a.order, page: a.page, per_page: a.per_page || 20 })}`) },

  { name: "ransomware_sector", tier: "Analyst+",
    description: "Ransomware exposure by sector: which groups hit a sector, with the CVEs reported alongside each group (inferred, each with a confidence score).",
    schema: { type: "object", properties: {
      sector: { type: "string", description: "a sector, e.g. healthcare" },
      actor: { type: "string", description: "a ransomware group slug, e.g. lockbit" },
      cve: { type: "string", description: "a CVE id" },
      kev: { type: "boolean", description: "KEV-listed CVEs only" },
      order: { type: "string", description: "sort order; default highest EPSS percentile first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 20 here)" } } },
    path: (a) => `/data/ransomware/sector-exposure?${qs({ sector: a.sector, actor: a.actor, cve: a.cve, kev: a.kev ? 1 : undefined, order: a.order, page: a.page, per_page: a.per_page || 20 })}` },

  { name: "lab_unique_c2", tier: "Analyst+",
    description: "Command-and-control infrastructure our first-party analysis surfaced that the public IOC feeds do NOT carry (status=lab_unique), or the set both we and a public feed agree on (corroborated).",
    schema: { type: "object", properties: {
      status: { type: "string", enum: ["lab_unique", "corroborated"], description: "default lab_unique" },
      kind: { type: "string", enum: ["domain", "url", "ip"] },
      family: { type: "string", description: "a malware family" },
      value: { type: "string", description: "an exact indicator value" },
      order: { type: "string", description: "sort order; default most recently observed first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 20 here)" } } },
    path: (a) => `/data/intel/ioc-overlap?${qs({ status: a.status || "lab_unique", kind: a.kind, family: a.family, value: a.value, order: a.order, page: a.page, per_page: a.per_page || 20 })}` },

  { name: "first_party_c2", tier: "Analyst+",
    description: "C2 domains real samples beaconed to during our own first-party analysis, filtered for noise: confirmed (also present in the extracted malware configuration) or corroborated (also present in a licence-cleared threat feed). Behavioral complement to the config and overlap feeds. Filter by confidence, minimum samples, or a specific domain; order by samples or recency.",
    schema: { type: "object", properties: {
      confidence: { type: "string", enum: ["confirmed", "corroborated"] },
      domain: { type: "string" }, min_samples: { type: "number" },
      order: { type: "string", description: "samples | recent" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/c2?${qs({ confidence: a.confidence, domain: a.domain, min_samples: a.min_samples, order: a.order, page: a.page, per_page: a.per_page || 50 })}` },

  { name: "malware_lab", tier: "Analyst+",
    description: "Our first-party analysis results grouped per malware family: samples analysed, configurations extracted, distinct C2 indicators, capabilities seen, and the CVEs its samples exploit, resolved to the curated malware entity where one exists. Pass family for one family's dossier, or filter the list by curated malware slug, minimum samples/CVEs; order by samples, cves, config, or c2.",
    schema: { type: "object", properties: {
      family: { type: "string", description: "family name, e.g. formbook" },
      malware: { type: "string", description: "curated malware slug" },
      min_samples: { type: "number" }, min_cves: { type: "number" },
      order: { type: "string", description: "samples | cves | config | c2" },
      page: { type: "number", description: "list only: 1-indexed page (default 1)" },
      per_page: { type: "number", description: "list only: results per page, max 100 (default 25 here)" } } },
    path: (a) => a.family
      ? `/data/intel/malware-lab/${enc(a.family)}`
      : `/data/intel/malware-lab?${qs({ malware: a.malware, min_samples: a.min_samples, min_cves: a.min_cves, order: a.order, page: a.page, per_page: a.per_page || 25 })}` },

  { name: "ioc_lookup", tier: "Analyst+",
    description: "Enrich an IOC (ip/domain/url/hash) with confidence, attribution and licensed observations, plus a reputation summary (first and last seen, how widely it was reported, the threat types seen on it, whether it is flagged malicious) and the related actors and malware the licensed feeds tie it to. For the technique and CVE pivots, follow the related malware or actor card.",
    schema: { type: "object", properties: { value: { type: "string" } }, required: ["value"] },
    // URL indicators go as a query parameter: the path form cannot carry encoded slashes (404 at the
    // origin's web server, 2026-11-30). ip/domain/hash keep the path form.
    path: (a) => /[\/?#%]/.test(String(a.value || "")) ? `/data/ioc?${qs({ value: a.value })}` : `/data/ioc/${enc(a.value)}` },

  { name: "ioc_list", tier: "Analyst+",
    description: "List indicators (ip/domain/url/hash), newest first, with confidence and first and last seen. Filter by type, minimum confidence, seen-since date, or the source slug shown in our responses (for example f1tym1-first-party for our own analysis, or a feed slug from the sources list).",
    schema: { type: "object", properties: {
      type: { type: "string", description: "ip | domain | url | sha256_hash | md5_hash | sha1_hash" },
      min_confidence: { type: "number", description: "confidence floor 0 to 100" },
      since: { type: "string", description: "last seen on or after (ISO date)" },
      source: { type: "string", description: "a source slug as shown in responses, e.g. f1tym1-first-party" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/ioc?${qs({ type: a.type, min_confidence: a.min_confidence, since: a.since, source: a.source, page: a.page, per_page: a.per_page })}` },

  { name: "phishing_nrd", tier: "Analyst+",
    description: "Newly-registered domains our model flags as high-risk phishing, corroborated by an independent licence-cleared threat feed. Each carries our phishing_score and the date we flagged it. Filter by minimum score, a specific domain, or flagged-since date; order by score or recency.",
    schema: { type: "object", properties: {
      min_score: { type: "number", description: "0 to 1" }, domain: { type: "string" },
      since: { type: "string", description: "ISO date, e.g. 2026-11-01" },
      order: { type: "string", description: "score | recent" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/phishing-nrd?${qs({ min_score: a.min_score, domain: a.domain, since: a.since, order: a.order, page: a.page, per_page: a.per_page || 50 })}` },

  { name: "typosquats", tier: "Analyst+",
    description: "Certificate-backed typosquat domains impersonating a brand provisioned to your account.",
    schema: { type: "object", properties: {
      brand: { type: "string", description: "a brand slug from the brands tool" },
      min_score: { type: "number", description: "typosquat score floor" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } }, required: ["brand"] },
    path: (a) => `/data/brand/${enc(a.brand)}/typosquats?${qs({ min_score: a.min_score, page: a.page, per_page: a.per_page })}` },

  { name: "deltas", tier: "Analyst+",
    description: "What's new since a timestamp: new CVEs, ransomware claims and news events. Victim names are withheld on every plan.",
    schema: { type: "object", properties: {
      since: { type: "string", description: "YYYY-MM-DD or YYYY-MM-DD HH:MM:SS (UTC), e.g. 2026-11-01 (default 24 hours ago)" },
      types: { type: "string", description: "comma list of cve, ransomware, news (default all three)" },
      per_type: { type: "number", description: "rows per type, max 200 (default 100)" } } },
    path: (a) => `/data/deltas?${qs({ since: a.since, types: a.types, per_type: a.per_type })}` },

  // ---- F2 "ship the join" surface (added 2026-12-03): full-text search, the graph node/compare
  //      views over the pivot engine, the CPE and infrastructure pivots, ransomware victim incidents,
  //      and the single-record dossiers (sample/advisory/event/cert). Each maps 1:1 to a live route. ----

  { name: "search", tier: "Analyst+",
    description: "One search box across the records we hold: CVEs, malware families, threat actors, ATT&CK techniques and multi-source news events. Exact ids and well-known vulnerability nicknames resolve first (so \"log4shell\" returns CVE-2021-44228 at the top), then name, alias and summary matches ranked by how widely a record is reported. Filter by type and cap the count.",
    schema: { type: "object", properties: {
      q: { type: "string", description: "what to search for, 2 to 200 characters, e.g. lockbit, log4shell, T1055" },
      type: { type: "string", enum: ["cve", "malware", "actor", "technique", "event"], description: "optional: restrict to one record kind" },
      limit: { type: "number", description: "1 to 50 (default 20)" } }, required: ["q"] },
    // The route's top-level `backend` field names an internal component; it is not part of the answer.
    omit: ["backend"],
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
    description: "The CVEs that name a given product (CPE), ranked KEV-first then by EPSS: plug an internet-scan or asset-inventory hit straight into our vulnerability record. Pass a CPE 2.3 string (e.g. cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*) or a legacy 2.2 URI; matched on the CPE's vendor and product.",
    schema: { type: "object", properties: { cpe: { type: "string", description: "a CPE string, e.g. cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*" } }, required: ["cpe"] },
    // The query form is the robust entry: it carries legacy 2.2 URIs (which contain a slash) and any
    // encoding the path form cannot. ip/domain/hash keep their own tools.
    path: (a) => `/data/cpe?${qs({ cpe: a.cpe })}` },

  { name: "infra_cluster", tier: "Analyst+",
    description: "The shared-infrastructure cluster around a seed domain or ASN: other hosts that share registration (same apex) or hosting (same IP or ASN) with the seed, over our first-party command-and-control, newly-registered-domain and cohosting set. first_party_c2 marks a server our own analysis saw malware contact. Passive clustering only (shared apex or shared hosting); pass a hostname or an ASN like AS12345.",
    schema: { type: "object", properties: { seed: { type: "string", description: "a hostname or an ASN, e.g. example.com or AS12345" } }, required: ["seed"] },
    path: (a) => `/data/infra/cluster/${enc(a.seed)}` },

  { name: "ransomware_incidents", tier: "Analyst+",
    description: "Individual ransomware victim claims from the crews' own leak sites: the group that claimed it, sector, country, attack and discovery dates, and whether the press corroborated it. Victim names are withheld on every plan for now. Observed claims, never an assessment of intent. Filter by sector, group, country or a since date; paginate with page and per_page.",
    schema: { type: "object", properties: {
      sector: { type: "string", description: "an industry group, e.g. Healthcare, Manufacturing, Professional Services (each result carries sector_group), or the spelling a source used" },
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

  // ---- P1-A mainstream parity (added 2026-12-03): IP/domain reputation, the entity cards still
  //      missing (malware, researcher), the arsenal/c2/epss/lead-time/detection/unpatchable/news/
  //      ransomware/bot-ip feeds. Each maps 1:1 to a live route; tier = the API's real gate. ----

  { name: "ip", tier: "Analyst+",
    description: "Look up any public IP address. Returns its network owner (ASN), network type (cloud, datacentre, VPN, Tor and similar), cloud provider, and the published range lists it sits in: known crawlers, internet scanners, privacy relays, VPNs, open proxies and Tor exits. When the address is in our threat data it also returns the full reputation profile: the threat types seen on it, how widely it was reported, whether it is flagged malicious, and when it was first and last seen. The coverage field says which answer you got (profile or network). Pass an IPv4 or IPv6 address.",
    schema: { type: "object", properties: { ip: { type: "string", description: "an IPv4 or IPv6 address, e.g. 185.220.101.1" } }, required: ["ip"] },
    path: (a) => `/data/ip/${enc(a.ip)}` },

  { name: "domain_age", tier: "Analyst+",
    description: "How old a domain is: its registration date, top-level domain and derived age. Domain age is the single signal that most often separates a throwaway attack domain from an established one. Pass an apex domain or a hostname.",
    schema: { type: "object", properties: { domain: { type: "string", description: "an apex domain or hostname, e.g. example.com" } }, required: ["domain"] },
    path: (a) => `/data/domain/${enc(a.domain)}` },

  { name: "domain_profile", tier: "Analyst+",
    description: "The full reputation profile for one hostname: its apex, hosting state and when that state last changed, plus the reputation signals we hold on it. Deeper than domain_age. Pass a hostname.",
    schema: { type: "object", properties: { hostname: { type: "string", description: "a hostname, e.g. login.example.com" } }, required: ["hostname"] },
    path: (a) => `/data/domain-profile/${enc(a.hostname)}` },

  { name: "malware", tier: "Community+",
    description: "Everything we hold on one malware family in a single call: aliases, type, the actors and campaigns that use it, the ATT&CK techniques it employs, the CVEs it exploits and related families. Each joined edge carries its confidence and basis, so a curated fact is never confused with a corpus inference. Pass a family slug or a known alias, e.g. qilin, mirai, asyncrat, cobalt-strike.",
    schema: { type: "object", properties: { slug: { type: "string", description: "a malware family slug or alias, e.g. qilin, mirai, asyncrat, cobalt-strike" } }, required: ["slug"] },
    path: (a) => `/data/malware/${enc(a.slug)}` },

  { name: "researcher", tier: "Analyst+",
    description: "The profile of one security researcher: who they are and the work we have tied to them. Pass the researcher slug.",
    schema: { type: "object", properties: { slug: { type: "string", description: "a researcher slug" } }, required: ["slug"] },
    path: (a) => `/data/researcher/${enc(a.slug)}` },

  { name: "arsenal", tier: "Analyst+",
    description: "The botnet arsenal: analysed samples that carry a working exploit, so you can see which malware actually weaponises a given CVE rather than merely being scored against it. Filter by CVE, malware family, or file platform; page through the list.",
    schema: { type: "object", properties: {
      cve: { type: "string", description: "a CVE id, e.g. CVE-2021-44228" },
      family: { type: "string", description: "a malware family name" },
      platform: { type: "string", description: "a file-platform substring, e.g. windows, elf" },
      order: { type: "string", description: "sort order; default most recently extracted first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/arsenal?${qs({ cve: a.cve, family: a.family, platform: a.platform, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "arsenal_cve", tier: "Analyst+",
    description: "Which malware families carry a working exploit for one CVE, with how many samples of each were seen. Pass the CVE id; page through the list.",
    schema: { type: "object", properties: {
      cve: { type: "string", description: "a CVE id, e.g. CVE-2021-44228" },
      order: { type: "string", description: "sort order; default most samples first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } }, required: ["cve"] },
    path: (a) => `/data/arsenal/cve/${enc(a.cve)}?${qs({ order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "c2_candidates", tier: "Analyst+",
    description: "Command-and-control candidates, scored: IPs and domains our signals flag as likely C2, each with its hosting state and how many independent signals point at it. Filter by kind, hosting state, or confirmed-only; order by signal count by default.",
    schema: { type: "object", properties: {
      kind: { type: "string", enum: ["ip", "domain"], description: "restrict to ip or domain candidates" },
      state: { type: "string", description: "hosting state, e.g. cloud, datacenter, residential" },
      confirmed: { type: "boolean", description: "only candidates already confirmed as C2 elsewhere" },
      order: { type: "string", description: "sort order; default most signals first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/c2/candidates?${qs({ kind: a.kind, state: a.state, confirmed: a.confirmed ? 1 : undefined, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "epss_movers", tier: "Analyst+",
    description: "CVEs whose exploit probability (EPSS) is moving the most, so you see risk rising before it is obvious. Filter by a current EPSS-percentile floor; ordered by the largest 30-day change by default.",
    schema: { type: "object", properties: {
      min_pct: { type: "number", description: "current EPSS-percentile floor, 0 to 100" },
      order: { type: "string", description: "sort order; default largest 30-day change first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/epss-movers?${qs({ min_pct: a.min_pct, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "feed_lead_time", tier: "Analyst+",
    description: "How early we flag things compared with the public feeds: our novelty lead time, the evidence that we surface items before they are widely reported. Page through the full list.",
    schema: { type: "object", properties: {
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/feed-lead-time?${qs({ page: a.page, per_page: a.per_page })}` },

  { name: "detection", tier: "Analyst+",
    description: "The Sigma detection-rule catalogue: open-standard rules you can deploy, filterable by severity level, maturity status, the ATT&CK technique or malware family they cover, or a title search. Use detection_rule for one rule's full body.",
    schema: { type: "object", properties: {
      level: { type: "string", enum: ["low", "medium", "high", "critical"], description: "rule severity level" },
      status: { type: "string", enum: ["stable", "test", "experimental"], description: "rule maturity status" },
      technique: { type: "string", description: "an ATT&CK technique id, e.g. T1055" },
      family: { type: "string", description: "a malware family name" },
      q: { type: "string", description: "title search" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/detection?${qs({ level: a.level, status: a.status, technique: a.technique, family: a.family, q: a.q, page: a.page, per_page: a.per_page })}` },

  { name: "detection_rule", tier: "Analyst+",
    description: "One Sigma detection rule with its full body, by its numeric id from the detection list.",
    schema: { type: "object", properties: { id: { type: "number", description: "the numeric rule id from the detection list" } }, required: ["id"] },
    path: (a) => `/data/detection/${enc(a.id)}` },

  { name: "unpatchable", tier: "Analyst+",
    description: "Exploited CVEs in end-of-life products: flaws being exploited in products that no longer receive fixes, so there is no patch to apply. Filter by lifecycle product, CPE vendor, KEV-listed only, or one CVE; ordered by EPSS percentile by default.",
    schema: { type: "object", properties: {
      product: { type: "string", description: "a lifecycle product name" },
      vendor: { type: "string", description: "a CPE vendor" },
      kev: { type: "boolean", description: "only CISA KEV-listed CVEs" },
      cve: { type: "string", description: "one CVE id" },
      order: { type: "string", description: "sort order; default highest EPSS percentile first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/unpatchable?${qs({ product: a.product, vendor: a.vendor, kev: a.kev ? 1 : undefined, cve: a.cve, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "news", tier: "Analyst+",
    description: "Correlated multi-source news events: stories seen across multiple outlets, each with the CVEs, malware families and actors it names and when it was first reported. Filter by since date, CVE, family or actor; ordered by first reported by default. Use event for one event's full record.",
    schema: { type: "object", properties: {
      since: { type: "string", description: "ISO date; events first reported on or after this" },
      cve: { type: "string", description: "a CVE id (exact)" },
      family: { type: "string", description: "a malware family (exact)" },
      actor: { type: "string", description: "a threat actor (exact)" },
      order: { type: "string", description: "sort order; default most recently first-reported first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/news?${qs({ since: a.since, cve: a.cve, family: a.family, actor: a.actor, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "ransomware", tier: "Analyst+",
    description: "Ransomware leak-site victim claims: individual victims a crew posted on its own leak site, with the group, victim sector and country, the attack and discovery dates, and whether the press corroborated it. Observed claims, never an assessment of intent. Victim names are withheld on every plan for now, so company-name search is unavailable; filter by group, sector, country, since date or corroborated-only.",
    schema: { type: "object", properties: {
      group: { type: "string", description: "attacker group, e.g. lockbit" },
      sector: { type: "string", description: "victim sector, e.g. healthcare" },
      country: { type: "string", description: "victim country" },
      since: { type: "string", description: "ISO date; attack or discovery date on or after this" },
      corroborated: { type: "boolean", description: "press-corroborated claims only" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/ransomware?${qs({ group: a.group, sector: a.sector, country: a.country, since: a.since, corroborated: a.corroborated ? 1 : undefined, page: a.page, per_page: a.per_page })}` },

  { name: "bot_ip", tier: "Analyst+",
    description: "The bot IP feed: IP addresses our bot detection has caught, each with its country, ASN, how it was caught and a confidence score. Filter by country, catch method, ASN, or a confidence floor; ordered by last seen by default.",
    schema: { type: "object", properties: {
      country: { type: "string", description: "ISO country code" },
      method: { type: "string", description: "how it was caught, e.g. classifier, js-fingerprint, honeypot" },
      asn: { type: "number", description: "an ASN number" },
      min_confidence: { type: "number", description: "confidence floor" },
      order: { type: "string", description: "sort order; default most recently seen first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/bot-ip?${qs({ country: a.country, method: a.method, asn: a.asn, min_confidence: a.min_confidence, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "bot_ip_stats", tier: "Analyst+",
    description: "A single summary row for the bot IP feed: how much noise the feed removes and the headline counts, for sizing the feed before you consume it.",
    schema: { type: "object", properties: {} },
    path: () => `/data/bot-ip/stats` },

  // ---- P1-B first-party intel parity (added 2026-12-03): the per-sample analysis detail surface.
  //      Every route is Analyst+ (any paid plan; 2026-12-03 tier-on-volume rule). Descriptions state
  //      OUTCOMES and confidence only; analysis method and tooling are never named. ----

  { name: "intel_behavior", tier: "Analyst+",
    description: "The behaviours one analysed sample showed at runtime, in plain words (name) with a category (tactic, e.g. defense-evasion, discovery, command-and-control) and the MITRE ATT&CK technique where one applies. Filter by sample sha256 or by ATT&CK id.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters)" },
      attack_id: { type: "string", description: "an ATT&CK technique id, e.g. T1055" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/behavior?${qs({ sha256: a.sha256, attack_id: a.attack_id, page: a.page, per_page: a.per_page })}` },

  { name: "intel_capability", tier: "Analyst+",
    description: "The static capability map for an analysed sample: the capabilities found in the sample's code, mapped to MITRE ATT&CK or the Malware Behavior Catalog, each with a confidence. Filter by sample sha256, a reference id, or kind.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters)" },
      ref_id: { type: "string", description: "an ATT&CK or behaviour-catalogue reference id" },
      kind: { type: "string", enum: ["attack", "mbc"], description: "which catalogue the reference id belongs to" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/capability?${qs({ sha256: a.sha256, ref_id: a.ref_id, kind: a.kind, page: a.page, per_page: a.per_page })}` },

  { name: "intel_capability_prevalence", tier: "Analyst+",
    description: "How rare each capability is across every sample we have analysed: the count of samples showing a given ATT&CK or Malware-Behavior-Catalog capability, so a common trick is told apart from a rare one. Filter by reference id or kind; ordered by sample count by default.",
    schema: { type: "object", properties: {
      ref_id: { type: "string", description: "an ATT&CK or behaviour-catalogue reference id" },
      kind: { type: "string", enum: ["attack", "mbc"], description: "which catalogue the reference id belongs to" },
      order: { type: "string", description: "sort order; default most samples first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/capability-prevalence?${qs({ ref_id: a.ref_id, kind: a.kind, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "sample_techniques", tier: "Analyst+",
    description: "The MITRE ATT&CK techniques found in each malware sample we analyzed: one row per sample and technique, with the technique id, its MITRE name and tactic, how strong the evidence is, a confidence value, how many places in the file's code point to it, and when we first and last saw it. Evidence 'code' means it was found in the file's code; 'code_and_run' means it was found in the code and also seen when the file ran in our lab. Confidence comes only from that evidence: 90 for code_and_run, 75 for code found at two or more places, 60 for code found at one place. It is an evidence strength, not a measured accuracy. Pass sha256 for one sample, or technique to find every sample that carries a technique.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters)" },
      technique: { type: "string", description: "an ATT&CK technique id, e.g. T1055 or T1055.012" },
      tactic: { type: "string", description: "an ATT&CK tactic, e.g. discovery, stealth, persistence" },
      evidence: { type: "string", enum: ["code", "code_and_run"], description: "optional evidence filter" },
      min_confidence: { type: "number", description: "confidence floor: 60, 75 or 90" },
      order: { type: "string", enum: ["confidence", "recent"], description: "sort order; default highest confidence first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/sample-techniques?${qs({ sha256: a.sha256, technique: a.technique, tactic: a.tactic, evidence: a.evidence, min_confidence: a.min_confidence, order: a.order, page: a.page, per_page: a.per_page || 50 })}` },

  { name: "intel_config", tier: "Analyst+",
    description: "Configurations extracted from analysed malware samples: the settings a sample was found to carry, one group per sample, with family, file type, disposition and when first seen. Filter by family, file type, or disposition; ordered by first seen by default.",
    schema: { type: "object", properties: {
      family: { type: "string", description: "a malware family" },
      file_type: { type: "string", description: "a file-type substring" },
      disposition: { type: "string", enum: ["malicious", "suspicious", "inconclusive"], description: "verdict on the sample" },
      order: { type: "string", description: "sort order; default most recently first-seen first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/config?${qs({ family: a.family, file_type: a.file_type, disposition: a.disposition, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "intel_config_ioc", tier: "Analyst+",
    description: "Command-and-control indicators pulled from extracted malware configurations: the domains, URLs and IPs (and decrypted-file references) a family's samples were configured to use, each with when it was last observed. Filter by family, indicator kind, or an exact value.",
    schema: { type: "object", properties: {
      family: { type: "string", description: "a malware family" },
      kind: { type: "string", enum: ["domain", "url", "ip", "decrypted_file"], description: "indicator kind" },
      value: { type: "string", description: "an exact indicator value" },
      order: { type: "string", description: "sort order; default most recently observed first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/config-ioc?${qs({ family: a.family, kind: a.kind, value: a.value, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "intel_config_sample", tier: "Analyst+",
    description: "The configuration extracted from one analysed sample, by its sha256: the settings recovered from that specific sample, stated as an outcome.",
    schema: { type: "object", properties: { sha256: { type: "string", description: "a sample sha256 (64 hex characters)" } }, required: ["sha256"] },
    path: (a) => `/data/intel/config/${enc(a.sha256)}` },

  { name: "intel_detections", tier: "Analyst+",
    description: "The detection outcome for an analysed sample: whether the sample was flagged and with what confidence, grouped per sample. Stated as an outcome. Filter by sample sha256 or family.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters)" },
      family: { type: "string", description: "a malware family (exact)" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/detections?${qs({ sha256: a.sha256, family: a.family, page: a.page, per_page: a.per_page })}` },

  { name: "intel_fingerprint", tier: "Analyst+",
    description: "The behavioural fingerprint sets computed for an analysed sample, usable to match it against others. Pass the sample sha256.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters); required in practice" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/fingerprint?${qs({ sha256: a.sha256, page: a.page, per_page: a.per_page })}` },

  { name: "intel_host_behavior", tier: "Analyst+",
    description: "The host artefacts an analysed sample touched at runtime: files, registry keys, processes, mutexes and the like, grouped per sample. Filter by sample sha256 or artefact type.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters)" },
      btype: { type: "string", description: "artefact type, e.g. file, registry, process, mutex" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/host-behavior?${qs({ sha256: a.sha256, btype: a.btype, page: a.page, per_page: a.per_page })}` },

  { name: "intel_keys", tier: "Analyst+",
    description: "Key material recovered from an analysed sample (for example encryption or configuration keys), stated as an outcome. Pass the sample sha256.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters); required in practice" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/keys?${qs({ sha256: a.sha256, page: a.page, per_page: a.per_page })}` },

  { name: "intel_samples", tier: "Analyst+",
    description: "The index of samples our first-party analysis has processed: sha256, malware family, family_tier, family_confidence, platform, disposition, confidence and first-seen date, one row per sample. Filter by family, platform, disposition, or a since date; ordered by first seen by default. Each sample carries two separate confidence readings that answer different questions. confidence (0 to 100) is how sure we are that the sample is malicious. It says nothing about which family it belongs to. family_tier and family_confidence say how sure we are of the family name. family_tier is one of: config-decoded, the name comes from the sample's own configuration, decoded from the file; rule-match, the sample matched a signature written for that family; probable, a likely name that has not earned a higher tier, for example because outside labels agree with it less than half the time, so treat it as a lead. family_confidence (0 to 1) is a cautious estimate of how often our name for that family agrees with independent outside labels, measured per family and re-measured every hour; a family with too few outside labels to measure on its own gets the figure for its tier. Both are null when we make no family claim. The two readings are independent: confidence 95 with family_confidence 0.15 means the sample is almost certainly malicious, but the family name is a weak guess.",
    schema: { type: "object", properties: {
      family: { type: "string", description: "a malware family" },
      platform: { type: "string", description: "platform, e.g. windows, linux" },
      disposition: { type: "string", enum: ["malicious", "suspicious", "inconclusive", "benign"], description: "verdict on the sample" },
      since: { type: "string", description: "ISO date; first seen on or after this" },
      order: { type: "string", description: "sort order; default most recently first-seen first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/samples?${qs({ family: a.family, platform: a.platform, disposition: a.disposition, since: a.since, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "intel_sample", tier: "Analyst+",
    description: "Everything our first-party analysis holds on one sample, by its sha256: family, family_tier, family_confidence, platform, disposition, confidence, size and the first and last time we saw it. Stated as an outcome; method and tooling are not part of the record. Each sample carries two separate confidence readings that answer different questions. confidence (0 to 100) is how sure we are that the sample is malicious. It says nothing about which family it belongs to. family_tier and family_confidence say how sure we are of the family name. family_tier is one of: config-decoded, the name comes from the sample's own configuration, decoded from the file; rule-match, the sample matched a signature written for that family; probable, a likely name that has not earned a higher tier, for example because outside labels agree with it less than half the time, so treat it as a lead. family_confidence (0 to 1) is a cautious estimate of how often our name for that family agrees with independent outside labels, measured per family and re-measured every hour; a family with too few outside labels to measure on its own gets the figure for its tier. Both are null when we make no family claim. The two readings are independent: confidence 95 with family_confidence 0.15 means the sample is almost certainly malicious, but the family name is a weak guess.",
    schema: { type: "object", properties: { sha256: { type: "string", description: "a sample sha256 (64 hex characters)" } }, required: ["sha256"] },
    path: (a) => `/data/intel/samples/${enc(a.sha256)}` },

  { name: "intel_sigma_coverage", tier: "Analyst+",
    description: "Which open-standard Sigma detection rules would have flagged an analysed sample's behaviour, so you can see where your own detections would have caught it or missed it. Filter by sample sha256 or ATT&CK id.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters)" },
      attack_id: { type: "string", description: "an ATT&CK technique id, e.g. T1055" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/sigma-coverage?${qs({ sha256: a.sha256, attack_id: a.attack_id, page: a.page, per_page: a.per_page })}` },

  { name: "intel_similar", tier: "Analyst+",
    description: "The nearest analysed samples to a given one by behavioural and structural similarity, strongest first. Pass the sample sha256.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters); required in practice" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/similar?${qs({ sha256: a.sha256, page: a.page, per_page: a.per_page })}` },

  { name: "intel_tls", tier: "Analyst+",
    description: "The TLS/JA3 fingerprints an analysed sample produced when it made encrypted connections, usable to hunt for the same client elsewhere. Filter by sample sha256 or a JA3 hash.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters)" },
      ja3: { type: "string", description: "a JA3 hash" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/tls?${qs({ sha256: a.sha256, ja3: a.ja3, page: a.page, per_page: a.per_page })}` },

  { name: "intel_tlsh", tier: "Analyst+",
    description: "The TLSH similarity hash computed for an analysed sample, usable for fuzzy matching against other files. Pass the sample sha256.",
    schema: { type: "object", properties: {
      sha256: { type: "string", description: "a sample sha256 (64 hex characters); required in practice" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/intel/tlsh?${qs({ sha256: a.sha256, page: a.page, per_page: a.per_page })}` },

  // ---- API parity (2026-12-08): every live API route has a tool (feedback: MCP must match the API).
  { name: "asn", tier: "Analyst+",
    description: "Reputation of one autonomous system (network operator): its name and country, its BGP ranking for malicious traffic, and how many of its addresses we have seen used in malicious activity. Pass an AS number, e.g. 13335 or AS13335.",
    schema: { type: "object", properties: { asn: { type: "string", description: "AS number, e.g. 13335 or AS13335" } }, required: ["asn"] },
    path: (a) => `/data/asn/${enc(String(a.asn || "").trim())}` },

  { name: "campaigns", tier: "Analyst+",
    description: "The campaign catalogue as a filterable list: named intrusion campaigns with aliases, dates, the actors they are attributed to, and their sources. Filter by attributed actor, a since date, or a text search over name, aliases and description.",
    schema: { type: "object", properties: {
      actor: { type: "string", description: "attributed actor slug, e.g. apt29" },
      since: { type: "string", description: "YYYY-MM-DD: campaigns active or updated on or after this date" },
      q: { type: "string", description: "text search over name, aliases and description" },
      order: { type: "string", enum: ["start", "updated", "name"] },
      page: { type: "number" }, per_page: { type: "number", description: "1 to 100" } } },
    path: (a) => `/data/campaigns?${qs({ actor: a.actor, since: a.since, q: a.q, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "brands", tier: "Analyst+",
    description: "The brands provisioned to your account for typosquat monitoring, with each brand's legitimate domains and how many lookalike domains we hold for it. Use a brand slug from here with the typosquats tool.",
    schema: { type: "object", properties: {} },
    path: () => "/data/brands" },

  { name: "brand_phishing", tier: "Analyst+",
    description: "Lookalike domains impersonating well-known brands that are confirmed against live phishing reports: the brand, the domain, its typosquat score and tier, when we first saw it, and the phishing evidence. Filter by brand or tier.",
    schema: { type: "object", properties: {
      brand: { type: "string", description: "brand, e.g. metamask" },
      tier: { type: "string", enum: ["high", "medium", "low"], description: "typosquat tier" },
      order: { type: "string", description: "sort order; default highest typosquat score first" },
      page: { type: "number" }, per_page: { type: "number", description: "1 to 100" } } },
    path: (a) => `/data/brand-phishing?${qs({ brand: a.brand, tier: a.tier, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "provenance", tier: "OEM",
    description: "The source-provenance and attribution kit: every source behind the data with its licence, whether it may be redistributed, the attribution text it requires, and any use restriction. Set redistributable to list only sources cleared for bundling, or format text for a ready-to-ship ATTRIBUTION.txt.",
    schema: { type: "object", properties: {
      redistributable: { type: "boolean", description: "only sources cleared for redistribution" },
      format: { type: "string", enum: ["json", "text"] } } },
    path: (a) => `/data/provenance?${qs({ redistributable: a.redistributable ? 1 : undefined, format: a.format === "text" ? "text" : undefined })}` },

  { name: "vendor_advisories", tier: "Analyst+",
    description: "One vendor's security-advisory feed: advisory id, title, the CVEs it covers, severity, dates and the link. Pass the advisory source slug, e.g. cisco, redhat, adobe-cna or apple-sofa (the vendor tool resolves product vendors to these for you).",
    schema: { type: "object", properties: {
      slug: { type: "string", description: "advisory source slug, e.g. cisco" },
      since: { type: "string", description: "ISO date; only advisories published on or after this" },
      limit: { type: "number", description: "max advisories (default 50)" } }, required: ["slug"] },
    path: (a) => `/data/vendor/${enc(a.slug)}/advisories?${qs({ since: a.since, limit: a.limit })}` },

  { name: "resolve", tier: "Community+",
    description: "Resolve any alias or identifier (a MITRE id such as G0102 or S0154, a vendor name for an actor, a malware alias) to its one canonical entity and every identifier we know for it.",
    schema: { type: "object", properties: { id: { type: "string", description: "e.g. G0102, S0154, Cozy Bear" } }, required: ["id"] },
    path: (a) => `/resolve/${enc(String(a.id || "").trim())}` },

  { name: "identifiers", tier: "Community+",
    description: "Every identifier we hold for one entity: aliases and ids across naming schemes (MITRE, vendor names, our own slug), each with its source.",
    schema: { type: "object", properties: {
      entity_type: { type: "string", description: "actor, malware, campaign, technique or cve" },
      entity_id: { type: "string", description: "entity slug or id, e.g. apt29" } }, required: ["entity_type", "entity_id"] },
    path: (a) => `/identifiers/${enc(a.entity_type)}/${enc(a.entity_id)}` },

  { name: "entity", tier: "Community+",
    description: "The structured record behind one public entity page: a CVE, actor, campaign, malware family, ATT&CK technique, weakness (CWE), attack pattern (CAPEC) or mitigation, with its names, aliases and core facts. Omit id to list entities of a type.",
    schema: { type: "object", properties: {
      type: { type: "string", enum: ["cve", "actor", "campaign", "malware", "technique", "weakness", "attack_pattern", "mitigation"] },
      id: { type: "string", description: "entity id or slug, e.g. apt29 or CVE-2024-3400; omit to list" },
      page: { type: "number" }, per_page: { type: "number" } }, required: ["type"] },
    path: (a) => a.id ? `/entity/${enc(a.type)}/${enc(a.id)}` : `/entity/${enc(a.type)}?${qs({ page: a.page, per_page: a.per_page })}` },

  // ---- API parity sweep (2026-12-13): routes that had no tool. ----
  { name: "cve", tier: "Community+",
    description: "One CVE record: summary, CVSS, EPSS, CISA KEV status, weakness (CWE), affected products and exploit flags. This is the CVE lookup every plan can use, including the free plan, for a CVE of any age. For everything we hold on a CVE in one call, use cve_full.",
    schema: { type: "object", properties: { cve: { type: "string", description: "e.g. CVE-2024-3400" } }, required: ["cve"] },
    path: (a) => `/data/cve/${enc(String(a.cve || "").trim().toUpperCase())}` },

  { name: "certificates", tier: "Analyst+",
    description: "TLS certificates tied to malicious use, newest first: domain, common name, issuer, serial, validity window, the malware family it was linked to and when we first saw it. Filter by exact domain, malware family or a since date. Use cert for one certificate.",
    schema: { type: "object", properties: {
      domain: { type: "string", description: "an exact domain" },
      malware: { type: "string", description: "a malware family slug, e.g. cobalt-strike" },
      since: { type: "string", description: "ISO date; first seen on or after this" },
      order: { type: "string", description: "sort order; default most recently first seen first" },
      page: { type: "number", description: "1-indexed page (default 1)" },
      per_page: { type: "number", description: "results per page, max 100 (default 50)" } } },
    path: (a) => `/data/certificates?${qs({ domain: a.domain, malware: a.malware, since: a.since, order: a.order, page: a.page, per_page: a.per_page })}` },

  { name: "bulk_manifest", tier: "Data Feed+",
    description: "The datasets available for bulk pull, with row counts, whether each supports deltas, and what is not bulk-exportable and why. Bulk pull is a delivery option on the Data Feed and OEM plans.",
    schema: { type: "object", properties: {} },
    path: () => "/data/bulk/manifest" },

  { name: "bulk_snapshot", tier: "Data Feed+",
    description: "Page through a whole dataset from the bulk manifest, raw dataset columns, in key order. Pass the next value from the previous page as cursor until more is false. Defaults to 100 rows per call here to keep answers readable; the API allows up to 10,000.",
    schema: { type: "object", properties: {
      dataset: { type: "string", description: "a dataset name from bulk_manifest, e.g. cve" },
      cursor: { type: "string", description: "the next value from the previous page" },
      limit: { type: "number", description: "rows per page, max 10,000 (default 100 here)" } }, required: ["dataset"] },
    path: (a) => `/data/bulk/snapshot?${qs({ dataset: a.dataset, cursor: a.cursor, limit: a.limit || 100 })}` },

  { name: "bulk_deltas", tier: "Data Feed+",
    description: "The rows of a bulk dataset that changed after a timestamp, same shape as bulk_snapshot. Pass the next value from the previous page as cursor until more is false. Defaults to 100 rows per call here; the API allows up to 10,000.",
    schema: { type: "object", properties: {
      dataset: { type: "string", description: "a dataset name from bulk_manifest, e.g. cve" },
      since: { type: "string", description: "ISO 8601, e.g. 2026-12-01T00:00:00Z" },
      cursor: { type: "string", description: "the next value from the previous page" },
      limit: { type: "number", description: "rows per page, max 10,000 (default 100 here)" } }, required: ["dataset", "since"] },
    path: (a) => `/data/bulk/deltas?${qs({ dataset: a.dataset, since: a.since, cursor: a.cursor, limit: a.limit || 100 })}` },

  // ---- Watchlist alerts (REST /watchlist). These change the account, so they carry their own
  //      annotations and send their arguments as a JSON body. The webhook signing secret
  //      (GET /watchlist/secret) is deliberately NOT a tool: a secret read into a chat ends up in
  //      the transcript. Read it with a direct call. ----
  { name: "watchlist_list", tier: "Community+",
    description: "List the watches on your key: each watch's id, type, value, delivery (email or webhook), when it was added and last checked, and how many new matches the last daily check found. Also returns how many watches your account uses and how many your plan allows, and sector_groups: the industries a sector watch can name.",
    schema: { type: "object", properties: {} },
    path: () => "/watchlist",
    annotations: { readOnlyHint: true, openWorldHint: false } },

  { name: "watchlist_add", tier: "Analyst+",
    description: "Add a watch, and we email you (or POST to your webhook) once a day when something new matches it. Types: cve (a CVE id alerts when it is added to CISA KEV; any other word alerts on newly published CVEs that mention it), actor and malware (new news events naming it), ransomware_group and sector (new ransomware claims; needs the ransomware alerts add-on; a sector is one of a fixed list of industries, returned by watchlist_list as sector_groups, such as Healthcare, Manufacturing or Financial Services, and a raw sector spelling like Health is saved as its industry), brand (new lookalike domains for a brand verified on your account; every paid plan). Adding the same type and value again updates its delivery instead of adding a second watch.",
    schema: { type: "object", properties: {
      type: { type: "string", enum: ["cve", "actor", "malware", "ransomware_group", "sector", "brand"], description: "what kind of thing to watch" },
      value: { type: "string", description: "what to watch, up to 191 characters, e.g. CVE-2024-3400, lazarus, lumma, qilin, Healthcare" },
      delivery: { type: "string", enum: ["email", "webhook"], description: "email (default) or webhook" },
      webhook_url: { type: "string", description: "an https address; required when delivery is webhook" } }, required: ["type", "value"] },
    method: "POST",
    body: (a) => ({ type: a.type, value: a.value, delivery: a.delivery, webhook_url: a.webhook_url }),
    path: () => "/watchlist",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false } },

  { name: "watchlist_remove", tier: "Community+",
    description: "Remove one of your watches by its id (from watchlist_list). Alerts for it stop at once.",
    schema: { type: "object", properties: { id: { type: "number", description: "the watch id" } }, required: ["id"] },
    method: "DELETE",
    path: (a) => {
      const id = Number(a.id);
      if (!Number.isInteger(id) || id <= 0) throw new Error("id must be a watch id from watchlist_list");
      return `/watchlist/${id}`;
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false } },

  // ---- Lookalike-brand monitoring (REST /typosquat/brands): add your own brand and official domains, see
  //      where each one stands, stop monitoring one. Same plan rules as the API: listing and removing work
  //      with any key; adding needs a paid plan and a free brand slot. ----
  { name: "brand_monitoring_list", tier: "Community+",
    description: "List the brands you have asked us to watch for lookalike domains, with each brand's status (pending_verification, pending, provisioned, removing, removed, rejected or live), its official domains, the domain-control check for each domain, and how many brands your plan allows. Analyst includes no brands, so eligible is false there until you buy a brand pack.",
    schema: { type: "object", properties: {} },
    path: () => "/typosquat/brands",
    annotations: { readOnlyHint: true, openWorldHint: false } },

  { name: "brand_monitoring_add", tier: "Analyst+",
    description: "Add a brand to lookalike-domain monitoring: give its name and up to 10 official domains. Monitoring starts once you confirm you control at least one domain: open the link we email to admin@ and postmaster@ at that domain and press Confirm, or add the DNS TXT record shown. Use your own registered domain, not a subdomain, free email domain or shared hosting domain. Uses one of your plan's brand slots (Team 1, Business 5; every paid plan from Analyst adds packs of 5). Only add domains you own or are authorised to protect.",
    schema: { type: "object", properties: {
      brand_name: { type: "string", description: "the brand's name, up to 190 characters" },
      domains: { type: "array", items: { type: "string" }, description: "the brand's official domains, e.g. [\"example.com\", \"example.net\"], up to 10" } },
      required: ["brand_name", "domains"] },
    method: "POST",
    body: (a) => ({ brand_name: a.brand_name, domains: a.domains }),
    path: () => "/typosquat/brands",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false } },

  { name: "brand_monitoring_remove", tier: "Community+",
    description: "Stop monitoring one of your brands by its brand_slug (from brand_monitoring_list). Its lookalike alerts stop and its slot is freed.",
    schema: { type: "object", properties: { slug: { type: "string", description: "the brand_slug from brand_monitoring_list" } }, required: ["slug"] },
    method: "DELETE",
    path: (a) => {
      const slug = String(a.slug || "").toLowerCase();
      if (!/^[a-z0-9._-]+$/.test(slug)) throw new Error("slug must be a brand_slug from brand_monitoring_list");
      return `/typosquat/brands/${enc(slug)}`;
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false } },
];

// Every data tool is a read-only GET that queries our live external corpus, so each one is a
// read-only, open-world operation. The watchlist tools that change the account set their own. The MCP spec carries this to clients in tools[].annotations
// (readOnlyHint / openWorldHint). It is uniform across the catalogue; a tool may override by
// setting its own `annotations`.
const DEFAULT_ANNOTATIONS = { readOnlyHint: true, openWorldHint: true };

export function listTools() {
  return TOOLS.map((t) => ({
    name: t.name,
    description: `${t.description} [${t.tier}]`,
    inputSchema: t.schema,
    annotations: t.annotations || DEFAULT_ANNOTATIONS,
  }));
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
    // GET unless the tool says otherwise (the watchlist and brand-monitoring add tools POST, their remove tools DELETE).
    const method = tool.method || "GET";
    const headers = { Authorization: `Bearer ${apiKey}`, Accept: "application/json", "User-Agent": `2mw-mcp/${CLIENT_VERSION}` };
    const init = { method, headers, cache: "no-store" };
    if (tool.body) {
      const b = Object.fromEntries(Object.entries(tool.body(args || {})).filter(([, v]) => v !== undefined && v !== null && v !== ""));
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(b);
    }
    res = await fetchImpl(url, init);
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
  if (tool.omit && body && typeof body === "object" && !Array.isArray(body)) for (const k of tool.omit) delete body[k];
  return { content: [{ type: "text", text: typeof body === "string" ? body : JSON.stringify(body, null, 2) }] };
}
