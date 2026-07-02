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

---

## What Can Be Synced

| Upstream Concept | Plugin Counterpart | Sync Trigger |
|-----------------|-------------------|--------------|
| Impact categories (Account Access, Data Leak, etc.) | `WPIDS_Impact_Classifier::IMPACT_CATEGORIES` | New category added upstream |
| Impact rating keys (Critical/High/Medium definitions) | `WPIDS_Impact_Classifier::CVSS_THRESHOLDS` + risk logic in `determine_risk()` | Rating levels change |
| CVE keyword-to-category mapping rules | `WPIDS_Impact_Classifier::build_keyword_rules()` | New patterns added upstream |
| Source code scan patterns (secrets, dangerous code) | `WPIDS_Source_Scanner::SCAN_PATTERNS` | Patterns added or updated |
| Category descriptions for business impact UI | `WPIDS_Impact_Classifier::IMPACT_CATEGORIES[]['description']` | Wording changes upstream |

### What Is NOT Synced (plugin-specific)

- CI/CD pipeline checks (Cat 7-9) — require infrastructure access, not plugin-level audit
- Zero-trust inner perimeter checks (Cat 11-13) — deployment-context dependent
- Runtime defense checks (Cat 18-22) — require server-level integration
- Auth perimeter checks (Cat 23-24) — require route-level access
- Prod Mode website scans (P1-P7) — passive HTTP observation, out of scope
- CDN/vendor script integrity checks (Cat 25-27) — require DOM-level inspection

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

Update `WPIDS_Impact_Classifier::IMPACT_CATEGORIES` in `free/includes/impact-classifier.php`:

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
`WPIDS_Source_Scanner::SCAN_PATTERNS`.

### 6. Update risk escalation thresholds

If the upstream changes its Impact Rating Key definitions, update:

- `WPIDS_Impact_Classifier::CVSS_THRESHOLDS` — CVSS score → risk level mapping
- `WPIDS_Impact_Classifier::determine_risk()` — severity + category → risk level logic

### 7. Regenerate tests

```bash
vendor/bin/phpunit tests/
```

Run the existing test suite to confirm nothing is broken.

### 8. Rebuild and verify

```bash
bash scripts/build.sh
unzip -l build/wp-insecure-dependency-scanner.zip
```

Verify the free ZIP contains no premium code.

---

## Version History

| Date | Upstream Version | Changes |
|------|-----------------|---------|
| 2026-07-02 | Initial sync | 6 categories (Account Access, Data Leak, Financial Theft, Ransomware, Outage, Defacement), 3 source scan patterns, CVSS-based risk mapping |
