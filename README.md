# @2mw/mcp: Two Minute Warning MCP server

Wire [**Two Minute Warning**](https://2mw.io) (2MW) threat intelligence into any MCP-compatible AI agent
(Claude Desktop, Cursor and others). Ask in plain words, for example *"is CVE-2021-44228 actually being exploited?"*,
*"what's the weaponization graph for Akira?"* or *"which of these CVEs have no detection rule?"*,
and the agent calls the 2mw API for you.

**Your key, your plan.** Every tool call is made with *your* API key, so your plan's quota and
delivery options apply exactly as they do on the REST API. The free plan opens 11 of the tools
(the CVE, actor, malware, entity and identifier lookups, for records of any age, plus your plan status
and listing or removing your own watches and monitored brands) at 50 requests a day and
500 a month, for non-commercial use; every paid plan reads all of the data, and the higher plans add
request volume, seats and delivery options (bulk pull, webhooks, brand monitoring). This server holds no
data and cannot get around the API's checks.

## Setup

Requires Node 18 or newer and a 2mw API key (from your dashboard). No other install step: `npx` fetches the package.

Prefer no local install? The same tools are hosted at `https://2mw.io/mcp` (see https://2mw.io/docs#mcp). This package is the stdio version for clients that cannot use a hosted endpoint.

**Claude Desktop**: add this to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "2mw": {
      "command": "npx",
      "args": ["-y", "@2mw/mcp"],
      "env": { "TMW_API_KEY": "tmw_live_your_key_here" }
    }
  }
}
```

Restart the app. The 2mw tools appear automatically.

## Options

| setting | default | notes |
|---|---|---|
| `TMW_API_KEY` or `--api-key KEY` | none (required) | Your 2mw API key. The flag wins over the variable. |
| `TMW_API_BASE` or `--api-base URL` | `https://2mw.io` | API base. Leave it alone unless support tells you otherwise. |

Check it without a key or network: `npx -y @2mw/mcp --list-tools`. Other flags: `--help`, `--version`.

## Tools

<!-- tools:start -->
92 tools. Each one is a single call to the 2mw.io API with your key.

| tool | plan | what it does |
|---|---|---|
| `whoami` | Community+ | Show the authenticated plan: tier, quota, entitlements and prepaid balance. |
| `exploited` | Analyst+ | The CVEs worth patching right now, ranked. |
| `cve_full` | Analyst+ | Everything we hold on one CVE in a single call: scores (CVSS, EPSS and its movement), exploitation status (KEV, in-the-wild, exploit availability, first-party confirmation, and whether our own lab reproduced the exploit), affected products and version ranges, patch timeline, the malware, actors and campaigns that use it, ATT&CK techniques, detection coverage, and source provenance. |
| `related` | Analyst+ | Pivot the knowledge graph: give any entity and get its related entities in one call. |
| `vendor` | Analyst+ | Everything we hold on one vendor in a single call: the CVEs it has published advisories for, its advisory feed, its patch velocity (median and p90 days to patch, how many of its CVEs have a first exploit date earlier than the first fix date on record, how many are on CISA KEV), the products its CVEs most affect, and the actors and malware that exploit the CVEs it advises on (the vendor to CVE to attacker join). |
| `sector` | Analyst+ | Everything we hold on one industry sector in a single call: the actors and malware that claimed victims in it (from the crews' own leak-site posts, marked observed, never an assessment of intent), the ransomware groups hitting it, and the CVEs reported alongside those groups ranked KEV-first then by EPSS. |
| `actor` | Community+ | Everything we hold on one threat actor in a single call: aliases, country and motivation, activity status, ransomware claim history (claimed victims, first and last claim, top target sectors and countries from the crew's own leak-site posts), the malware and campaigns attributed to it, the ATT&CK techniques it uses, the CVEs it exploits, and related_actors: other crews tied to it (the same leak operation under another name, a rebrand, or a leak site reposting another crew's earlier victims), each inferred with its confidence and the measured victim overlap (shared victims, dates, median lag). |
| `compare` | Analyst+ | Check a 'we beat vendor X' claim in one call: our record for an entity plus the list of per-record fields that vendor publicly documents for that entity type, each marked present_in_ours (true, false or partial) with the path into our record, a summary (fields_theirs, fields_ours_present, overlap_ratio) and ours_only (sections we carry that the vendor's record lacks). |
| `exploitation_evidence` | Analyst+ | Graded exploitation evidence for a CVE, strongest first: observed (a sample exploited it during our own analysis), reproduced (our own lab reran the exploit and it worked), confirmed (CISA KEV or in-the-wild reporting), static (carried by analysed malware), poc_available (a public exploit exists), scored (EPSS only). |
| `exploit_fields` | Analyst+ | Per-CVE exploit fields and a maturity grade. |
| `observed_exploit` | Analyst+ | CVEs where our own first-party analysis confirmed a real sample exploiting the flaw (asserted, not inferred from a score). |
| `exploit_timing` | Analyst+ | Exploit-before-patch timing for CVEs: the first exploit date on record against the first fix date on record, and the gap in days (exposure window). |
| `detection_coverage` | Analyst+ | Which Sigma rules actually detect a CVE, or the absence of any (your detection blind spots). |
| `technique` | Analyst+ | Resolve a MITRE ATT&CK technique and pivot the OTHER way: the malware, actors, campaigns and CVEs that use or enable it, plus defensive coverage (detections, mitigations, atomic tests). |
| `technique_coverage` | Analyst+ | Everything we hold for one MITRE ATT&CK technique in a single call: the technique record, the actors, malware and campaigns asserted to use it, the CVEs mapped to it, detection content counts by type (Sigma rules by level and log source, first-party lab capability prevalence, family signature rule count), ATT&CK and D3FEND mitigations, Atomic Red Team test coverage, and a procedures section: for each actor, malware or campaign edge, the procedure text and the public report it came from, so you can check the sighting source yourself. |
| `technique_sightings` | Analyst+ | The actors and malware families seen using one MITRE ATT&CK technique across published security reporting (news coverage, vendor research and government advisories). |
| `entity_technique_sightings` | Analyst+ | The MITRE ATT&CK techniques one actor or malware family is seen using across published security reporting (news coverage, vendor research and government advisories). |
| `weaponization_graph` | Analyst+ | Traverse the weaponization graph from a malware family, actor or campaign: CVE -> malware -> actor -> campaign. |
| `patch_velocity` | Analyst+ | How fast a vendor ships fixes: median and p90 days to patch, how many of its CVEs have a first exploit date earlier than the first fix date on record, and how many are on CISA KEV. |
| `ransomware_sector` | Analyst+ | Ransomware exposure by sector: which groups hit a sector, with the CVEs reported alongside each group (inferred, each with a confidence score). |
| `lab_unique_c2` | Analyst+ | Command-and-control infrastructure our first-party analysis surfaced that the public IOC feeds do NOT carry (status=lab_unique), or the set both we and a public feed agree on (corroborated). |
| `first_party_c2` | Analyst+ | C2 domains real samples beaconed to during our own first-party analysis, filtered for noise: confirmed (also present in the extracted malware configuration) or corroborated (also present in a licence-cleared threat feed). |
| `malware_lab` | Analyst+ | Our first-party analysis results grouped per malware family: samples analysed, configurations extracted, distinct C2 indicators, capabilities seen, and the CVEs its samples exploit, resolved to the curated malware entity where one exists. |
| `ioc_lookup` | Analyst+ | Enrich an IOC (ip/domain/url/hash) with confidence, attribution and licensed observations, plus a reputation summary (first and last seen, how widely it was reported, the threat types seen on it, whether it is flagged malicious) and the related actors and malware the licensed feeds tie it to. |
| `ioc_list` | Analyst+ | List indicators (ip/domain/url/hash), newest first, with confidence and first and last seen. |
| `phishing_nrd` | Analyst+ | Newly-registered domains our model flags as high-risk phishing, corroborated by an independent licence-cleared threat feed. |
| `typosquats` | Analyst+ | Certificate-backed typosquat domains impersonating a brand provisioned to your account. |
| `deltas` | Analyst+ | What's new since a timestamp: new CVEs, ransomware claims and news events. |
| `search` | Analyst+ | One search box across the records we hold: CVEs, malware families, threat actors, ATT&CK techniques and multi-source news events. |
| `graph_node` | Analyst+ | The depth-1 neighbourhood of any entity as a node-and-edge graph: the entity plus everything it connects to in one hop, oriented as a directed graph. |
| `graph_compare` | Analyst+ | What two entities of the same type have in common in the knowledge graph: the entities both of them connect to, with an overlap score (shared count and Jaccard). |
| `cpe` | Analyst+ | The CVEs that name a given product (CPE), ranked KEV-first then by EPSS: plug an internet-scan or asset-inventory hit straight into our vulnerability record. |
| `infra_cluster` | Analyst+ | The shared-infrastructure cluster around a seed domain or ASN: other hosts that share registration (same apex) or hosting (same IP or ASN) with the seed, over our first-party command-and-control, newly-registered-domain and cohosting set. |
| `ransomware_incidents` | Analyst+ | Individual ransomware victim claims from the crews' own leak sites: the group that claimed it, sector, country, attack and discovery dates, and whether the press corroborated it. |
| `sample` | Analyst+ | Our first-party verdict on one analysed sample by its sha256: what it is (disposition and malware family), how confident we are, file type and size, platform, and when we first and last saw it. |
| `advisory` | Analyst+ | One vendor security advisory as the vendor published it: title, severity, CVSS, the CVEs it covers, affected products, publish and update dates, and links to the advisory and its mitigations. |
| `event` | Analyst+ | One multi-source news event: a story seen across multiple outlets, with how many outlets covered it, when we first saw it versus when it was first reported (our novelty lead time), and the CVEs, malware families and actors it names. |
| `cert` | Analyst+ | One certificate tied to malicious use: issuer, validity window, common name and the malware family it was linked to. |
| `ip` | Analyst+ | Look up any public IP address. |
| `domain_age` | Analyst+ | How old a domain is: its registration date, top-level domain and derived age. |
| `domain_profile` | Analyst+ | The full reputation profile for one hostname: its apex, hosting state and when that state last changed, plus the reputation signals we hold on it. |
| `malware` | Community+ | Everything we hold on one malware family in a single call: aliases, type, the actors and campaigns that use it, the ATT&CK techniques it employs, the CVEs it exploits and related families. |
| `researcher` | Analyst+ | The profile of one security researcher: who they are and the work we have tied to them. |
| `arsenal` | Analyst+ | The botnet arsenal: analysed samples that carry a working exploit, so you can see which malware actually weaponises a given CVE rather than merely being scored against it. |
| `arsenal_cve` | Analyst+ | Which malware families carry a working exploit for one CVE, with how many samples of each were seen. |
| `c2_candidates` | Analyst+ | Command-and-control candidates, scored: IPs and domains our signals flag as likely C2, each with its hosting state and how many independent signals point at it. |
| `epss_movers` | Analyst+ | CVEs whose exploit probability (EPSS) is moving the most, so you see risk rising before it is obvious. |
| `feed_lead_time` | Analyst+ | How early we flag things compared with the public feeds: our novelty lead time, the evidence that we surface items before they are widely reported. |
| `detection` | Analyst+ | The Sigma detection-rule catalogue: open-standard rules you can deploy, filterable by severity level, maturity status, the ATT&CK technique or malware family they cover, or a title search. |
| `detection_rule` | Analyst+ | One Sigma detection rule with its full body, by its numeric id from the detection list. |
| `unpatchable` | Analyst+ | Exploited CVEs in end-of-life products: flaws being exploited in products that no longer receive fixes, so there is no patch to apply. |
| `news` | Analyst+ | Correlated multi-source news events: stories seen across multiple outlets, each with the CVEs, malware families and actors it names and when it was first reported. |
| `ransomware` | Analyst+ | Ransomware leak-site victim claims: individual victims a crew posted on its own leak site, with the group, victim sector and country, the attack and discovery dates, and whether the press corroborated it. |
| `bot_ip` | Analyst+ | The bot IP feed: IP addresses our bot detection has caught, each with its country, ASN, how it was caught and a confidence score. |
| `bot_ip_stats` | Analyst+ | A single summary row for the bot IP feed: how much noise the feed removes and the headline counts, for sizing the feed before you consume it. |
| `intel_behavior` | Analyst+ | The behaviours one analysed sample showed at runtime, in plain words (name) with a category (tactic, e.g. |
| `intel_capability` | Analyst+ | The static capability map for an analysed sample: the capabilities found in the sample's code, mapped to MITRE ATT&CK or the Malware Behavior Catalog, each with a confidence. |
| `intel_capability_prevalence` | Analyst+ | How rare each capability is across every sample we have analysed: the count of samples showing a given ATT&CK or Malware-Behavior-Catalog capability, so a common trick is told apart from a rare one. |
| `sample_techniques` | Analyst+ | The MITRE ATT&CK techniques found in each malware sample we analyzed: one row per sample and technique, with the technique id, its MITRE name and tactic, how strong the evidence is, a confidence value, how many places in the file's code point to it, and when we first and last saw it. |
| `intel_config` | Analyst+ | Configurations extracted from analysed malware samples: the settings a sample was found to carry, one group per sample, with family, file type, disposition and when first seen. |
| `intel_config_ioc` | Analyst+ | Command-and-control indicators pulled from extracted malware configurations: the domains, URLs and IPs (and decrypted-file references) a family's samples were configured to use, each with when it was last observed. |
| `intel_config_sample` | Analyst+ | The configuration extracted from one analysed sample, by its sha256: the settings recovered from that specific sample, stated as an outcome. |
| `intel_detections` | Analyst+ | The detection outcome for an analysed sample: whether the sample was flagged and with what confidence, grouped per sample. |
| `intel_fingerprint` | Analyst+ | The behavioural fingerprint sets computed for an analysed sample, usable to match it against others. |
| `intel_host_behavior` | Analyst+ | The host artefacts an analysed sample touched at runtime: files, registry keys, processes, mutexes and the like, grouped per sample. |
| `intel_keys` | Analyst+ | Key material recovered from an analysed sample (for example encryption or configuration keys), stated as an outcome. |
| `intel_samples` | Analyst+ | The index of samples our first-party analysis has processed: sha256, malware family, family_tier, family_confidence, platform, disposition, confidence and first-seen date, one row per sample. |
| `intel_sample` | Analyst+ | Everything our first-party analysis holds on one sample, by its sha256: family, family_tier, family_confidence, platform, disposition, confidence, size and the first and last time we saw it. |
| `intel_sigma_coverage` | Analyst+ | Which open-standard Sigma detection rules would have flagged an analysed sample's behaviour, so you can see where your own detections would have caught it or missed it. |
| `intel_similar` | Analyst+ | The nearest analysed samples to a given one by behavioural and structural similarity, strongest first. |
| `intel_tls` | Analyst+ | The TLS/JA3 fingerprints an analysed sample produced when it made encrypted connections, usable to hunt for the same client elsewhere. |
| `intel_tlsh` | Analyst+ | The TLSH similarity hash computed for an analysed sample, usable for fuzzy matching against other files. |
| `asn` | Analyst+ | Reputation of one autonomous system (network operator): its name and country, its BGP ranking for malicious traffic, and how many of its addresses we have seen used in malicious activity. |
| `campaigns` | Analyst+ | The campaign catalogue as a filterable list: named intrusion campaigns with aliases, dates, the actors they are attributed to, and their sources. |
| `brands` | Analyst+ | The brands provisioned to your account for typosquat monitoring, with each brand's legitimate domains and how many lookalike domains we hold for it. |
| `brand_phishing` | Analyst+ | Lookalike domains impersonating well-known brands that are confirmed against live phishing reports: the brand, the domain, its typosquat score and tier, when we first saw it, and the phishing evidence. |
| `provenance` | OEM | The source-provenance and attribution kit: every source behind the data with its licence, whether it may be redistributed, the attribution text it requires, and any use restriction. |
| `vendor_advisories` | Analyst+ | One vendor's security-advisory feed: advisory id, title, the CVEs it covers, severity, dates and the link. |
| `resolve` | Community+ | Resolve any alias or identifier (a MITRE id such as G0102 or S0154, a vendor name for an actor, a malware alias) to its one canonical entity and every identifier we know for it. |
| `identifiers` | Community+ | Every identifier we hold for one entity: aliases and ids across naming schemes (MITRE, vendor names, our own slug), each with its source. |
| `entity` | Community+ | The structured record behind one public entity page: a CVE, actor, campaign, malware family, ATT&CK technique, weakness (CWE), attack pattern (CAPEC) or mitigation, with its names, aliases and core facts. |
| `cve` | Community+ | One CVE record: summary, CVSS, EPSS, CISA KEV status, weakness (CWE), affected products and exploit flags. |
| `certificates` | Analyst+ | TLS certificates tied to malicious use, newest first: domain, common name, issuer, serial, validity window, the malware family it was linked to and when we first saw it. |
| `bulk_manifest` | Data Feed+ | The datasets available for bulk pull, with row counts, whether each supports deltas, and what is not bulk-exportable and why. |
| `bulk_snapshot` | Data Feed+ | Page through a whole dataset from the bulk manifest, raw dataset columns, in key order. |
| `bulk_deltas` | Data Feed+ | The rows of a bulk dataset that changed after a timestamp, same shape as bulk_snapshot. |
| `watchlist_list` | Community+ | List the watches on your key: each watch's id, type, value, delivery (email or webhook), when it was added and last checked, and how many new matches the last daily check found. |
| `watchlist_add` | Analyst+ | Add a watch, and we email you (or POST to your webhook) once a day when something new matches it. |
| `watchlist_remove` | Community+ | Remove one of your watches by its id (from watchlist_list). |
| `brand_monitoring_list` | Community+ | List the brands you have asked us to watch for lookalike domains, with each brand's status (pending_verification, pending, provisioned, removing, removed, rejected or live), its official domains, the domain-control check for each domain, and how many brands your plan allows. |
| `brand_monitoring_add` | Analyst+ | Add a brand to lookalike-domain monitoring: give its name and up to 10 official domains. |
| `brand_monitoring_remove` | Community+ | Stop monitoring one of your brands by its brand_slug (from brand_monitoring_list). |
<!-- tools:end -->

The plan column is a guide; the API makes the real check. A call outside your plan returns the API's own refusal with an upgrade link, and a call over your quota returns its rate-limit message.

(c) Two Minute Warning LLC. Use of the data is governed by the Terms and Data Licence at https://2mw.io.
