# Skill Sync: Vulnerability Classification Upstream

The business impact classification in `free/includes/impact-classifier.php` is derived from the
[AI-Era Vulnerability Scanner](https://github.com/adrianmikula/AgentSkills/tree/main/ai-era-vulnerability-scanner)
Skill in the `adrianmikula/AgentSkills` repository. This document describes how to sync
changes from that upstream source of truth into this plugin.

---

## Upstream Location

| Artifact | URL |
|----------|-----|
| Skill definition | `https://github.com/adrianmikula/AgentSkills/blob/main/ai-era-vulnerability-scanner/Skill.md` |
| Resource files | `https://github.com/adrianmikula/AgentSkills/tree/main/ai-era-vulnerability-scanner/resources/` |
| Local sync config | `skills/ai-era-vulnerability-scanner/config.yaml` |
| Local code mapping | `skills/ai-era-vulnerability-scanner/mapping.toml` |
| Vendored upstream spec | `skills/ai-era-vulnerability-scanner/SKILL.md` |
| Sync workflow | `skills/ai-era-vulnerability-scanner/SKILL_SYNC.md` |

---

## What Can Be Synced

| Upstream Concept | Plugin Counterpart | Sync Trigger |
|-----------------|-------------------|--------------|
| Impact categories (Account Access, Data Leak, etc.) | `CMSS_Impact_Classifier::IMPACT_CATEGORIES` | New category added upstream |
| Impact rating keys (Critical/High/Medium definitions) | `CMSS_Impact_Classifier::CVSS_THRESHOLDS` + risk logic in `determine_risk()` | Rating levels change |
| CVE keyword-to-category mapping rules | `CMSS_Impact_Classifier::build_keyword_rules()` | New patterns added upstream |
| Source code scan patterns (secrets, dangerous code, CDN/SRI, AI/agentic surfaces, Cat 27, Cat 32–34 future-horizon) | `CMSS_Source_Scanner::SCAN_PATTERNS` + `scan_content()` | Patterns added or updated |
| Client JS security patterns (exposed LLM keys, Cat 27 admin-conditioned payloads, P7c vector/memory surfaces) | `CMSS_JS_Scanner::JS_SECURITY_PATTERNS` + `scan_js_security_patterns()` | Client JS checks added or updated |
| Category descriptions for business impact UI | `CMSS_Impact_Classifier::IMPACT_CATEGORIES[]['description']` | Wording changes upstream |
| Impact rating tiers (incl. 🟣 Future) | `risk='future'` on source/JS findings; `CVSS_THRESHOLDS` + `determine_risk()` for CVEs | Rating levels change |

### What Is NOT Synced (plugin-specific)

- CI/CD pipeline checks (Cat 7-9) — require infrastructure access, not plugin-level audit
- Zero-trust inner perimeter checks (Cat 11-13) — deployment-context dependent
- Runtime defense checks (Cat 18-22) — require server-level integration
- Auth perimeter checks (Cat 23-24) — require route-level access
- Prod Mode website scans (P1-P7b) — passive external HTTP observation, out of scope (except static WP Abilities API & client JS key checks synced into source/JS scanners)

---

## Sync Procedure

### 1. Fetch the upstream Skill.md

```bash
curl -O https://raw.githubusercontent.com/adrianmikula/AgentSkills/main/ai-era-vulnerability-scanner/Skill.md
```

### 2. Extract category information

Search for the **Impact Categories** table and the **Impact Rating Key** section in `Skill.md`.
These define the canonical set of business impact tags and their meanings.

### 3. Map to plugin constants

Update `CMSS_Impact_Classifier::IMPACT_CATEGORIES` in `free/includes/impact-classifier.php`:

- `label` — human-readable category name
- `icon` — WordPress admin dashicon class (use `dashicons-*` that best represents the category)
- `risk_label` — short risk description
- `description` — plain-language business consequence for the admin UI

If a new category is added upstream, add a new entry. If an existing category is removed, mark
it as deprecated (do not delete — old scan results may reference it).

### 4. Update keyword rules

The Dev Mode checklist in `Skill.md` contains Look For columns that describe patterns for each
check. Extract relevant keywords and add them to `build_keyword_rules()`.

Each mapping rule is a regex pattern in one of the category arrays. Patterns are matched against
a combined string of the CVE description, CVE ID, and library name.

### 5. Update source code scan patterns

If the upstream adds new secrets patterns or dangerous code patterns, update
`CMSS_Source_Scanner::SCAN_PATTERNS`.

### 6. Update risk escalation thresholds

If the upstream changes its Impact Rating Key definitions, update:

- `CMSS_Impact_Classifier::CVSS_THRESHOLDS` — CVSS score → risk level mapping
- `CMSS_Impact_Classifier::determine_risk()` — severity + category → risk level logic

### 7. Regenerate tests

```bash
vendor/bin/phpunit tests/
```

Run the existing test suite to confirm nothing is broken.

### 8. Rebuild and verify

```bash
bash scripts/build.sh
unzip -l build/codemedic-supplyscope.zip
```

Verify the free ZIP contains no premium code.

---

## Version History

| Date | Upstream Version | Changes |
|------|-----------------|---------|
| 2026-07-02 | Initial sync (`82d761a`) | 6 categories (Account Access, Data Leak, Financial Theft, Ransomware, Outage, Defacement), 3 source scan patterns, CVSS-based risk mapping |
| 2026-12-27 | v2.0.0 (`04b5ace`) | Added payment skimming wording to Financial Theft; expanded CVE keyword rules for Cat 17, 25–31, and WP Abilities API; added `sk-proj-`, `sk-ant-`, `github_pat_`, `sk_live_`, and `LITELLM_MASTER_KEY` secret patterns; added `cdn_no_sri` (Cat 25 inline `<script>` & external `wp_enqueue_script`), `ai_agent_surface` (WP `wp_register_ability` unauthenticated callback, curl/wget pipe-to-shell, unsanitized LLM prompts), and `admin_conditioned_payload` (Cat 27) to `CMSS_Source_Scanner`; added client JS LLM key (P7) and Cat 27 payload detection to `CMSS_JS_Scanner`; added `skills/ai-era-vulnerability-scanner/config.yaml` and `mapping.toml` |
| 2026-01-01 | spec vendored (`7032383`) | Vendored upstream `Skill.md` as `skills/ai-era-vulnerability-scanner/SKILL.md` and added `SKILL_SYNC.md` workflow doc. |
| 2026-01-01 | v2.1.0 (`7032383`) | Synced upstream Future-horizon additions: new 🟣 **Future** impact rating tier mapped to `risk='future'` on findings (proactive hardening — does not feed `CVSS_THRESHOLDS`/`determine_risk()` and does not escalate `calculate_highest_risk()`); new `CMSS_Source_Scanner` groups `model_artifact_supply_chain` (Cat 32: `trust_remote_code`, unsafe `torch.load`/pickle/joblib, unpinned HF artifacts, `.gguf`/`.pt`/`.pkl`/`.bin` references), `rag_vector_store` (Cat 33: vector DB clients/endpoints, `similarity_search`), `agent_memory_isolation` (Cat 34: Mem0/Zep/LangGraph memory stores, unbound memory writes); new `CMSS_JS_Scanner` group `js_exposed_vector_memory_surface` (P7c: vector DB cloud hosts, `/collections`/`/api/tags`/`/v1/schema` endpoints, vector/memory API key names, downloadable model artifacts); expanded CVE keyword rules for Cat 32–34 terms. Also fixed test bootstrap: removed composer `files` autoload of `shared/*.php` (its `ABSPATH` guard silently killed the PHPUnit runner) and repaired stale WP-function mocks in `MainPluginTest`, `PluginLoadingStartupTest`, `AdminPluginVulnerabilitiesTest`, `AdminTest`. |
