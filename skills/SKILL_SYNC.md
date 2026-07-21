# SKILL_SYNC.md — api-data-verifier

> This file maps the **api-data-verifier** skill (upstream spec) to the downstream
> PHP implementation. When the skill changes, follow the sync workflow below.

---

## Architecture-Aligned Skill Map

```
┌──────────────────────────────────────────────────────────────────────────┐
│                        SKILL → CODE FLOW                                 │
├──────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  ┌─────────────────┐     skill-sync     ┌─────────────────────────────┐  │
│  │  SKILL (upstream)│  ────────────────→ │  PHP CODE (downstream)      │  │
│  │  api-data-       │  ←──────────────── │  free/includes/cve-client   │  │
│  │  verifier/       │  reverse-sync      │  free/includes/patch-       │  │
│  │  SKILL.md        │                    │  velocity.php               │  │
│  └─────────────────┘                    └─────────────────────────────┘  │
│                                                                          │
│  APIs verified:        Code that consumes:                               │
│  - OSV batch      →    cve-client.php:query_osv()                       │
│  - OSV individual →    cve-client.php:fetch_osv_vulns()                  │
│  - NVD            →    patch-velocity.php:query_nvd_for_plugin()         │
│  - WPVulnerability→    patch-velocity.php:query_wpvulnerability_for...() │
│  - WP.org Info    →    patch-velocity.php:fetch_plugin_versions()        │
│  - WP.org Download→    patch-velocity.php:try_download_header_timestamp()│
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Skill Sections → Code Locations

| Skill Section | Config Path | Code File | Function | Test |
|---------------|-------------|-----------|----------|------|
| Step 2 — OSV Batch | `apis.osv_batch.url` | `cve-client.php:102` | `query_osv()` | `CveClientTest.php` |
| Step 3 — OSV Individual | `apis.osv_individual.url_template` | `cve-client.php:174` | `fetch_osv_vulns()` | `CveClientTest.php` |
| Step 3 — Field extraction | `osv_field_map.individual_response` | `cve-client.php:221` | `osv_vuln_to_patch()` | `CveClientTest.php` |
| Step 3 — CVE ID extraction | `osv_field_map.individual_response.cve_id_from_alias` | `cve-client.php:271` | `extract_cve_id()` | `CveClientTest.php` |
| Step 3 — Severity extraction | `osv_field_map.individual_response.severity` | `cve-client.php:285` | `extract_osv_severity()` | `CveClientTest.php` |
| Step 4 — NVD Query | `apis.nvd.url` | `patch-velocity.php:687` | `query_nvd_for_plugin()` | `PatchVelocityTest.php` |
| Step 4 — Plugin matching | `nvd_field_map` | `patch-velocity.php:608` | `cve_matches_plugin()` | `PatchVelocityTest.php` |
| Step 4 — CPE matching | `nvd_field_map` | `patch-velocity.php:608` | `cpe_matches_plugin()` | `PatchVelocityTest.php` |
| Step 4 — Version regex | — | `patch-velocity.php:661` | `extract_fixed_version()` | `PatchVelocityTest.php` |
| Step 5 — WPV Query | `apis.wpvulnerability.url_template` | `patch-velocity.php:424` | `query_wpvulnerability_for_plugin()` | `PatchVelocityTest.php` |
| Step 6 — WP.org Info | `apis.wp_plugin_info.url_template` | `patch-velocity.php:337` | `fetch_plugin_versions()` | `PatchVelocityTest.php` |
| Step 7 — WP.org Download | `apis.wp_download.url_template` | `patch-velocity.php:292` | `try_download_header_timestamp()` | `PatchVelocityTest.php` |
| Cross-API — Merge | — | `patch-velocity.php:514` | `merge_cve_sources()` | `PatchVelocityTest.php` |
| Cross-API — Eligibility | — | `codemedic-supplyscope.php:295` | `cmss_do_discovery()` | `MainPluginTest.php` |
| Cross-API — Scoring | — | `patch-velocity.php:80` | `calculate_scores()` | `PatchVelocityTest.php` |

---

## Sync Workflow

### Forward Sync (Skill → Code)

When the skill spec changes (new API endpoint, field mapping, or extraction logic):

1. **Update `config.yaml`** — change the API URL, field map, or parameters
2. **Update `mapping.toml`** — add/modify the `[[capabilities.sections]]` entry
3. **Update PHP code** — modify the function referenced in `impl_files`
4. **Update tests** — modify the test file referenced in `test_files`
5. **Run verification:**
   ```bash
   # Verify the API response matches the skill's expected shape
   curl -s -X POST 'https://api.osv.dev/v1/querybatch' \
     -H 'Content-Type: application/json' \
     -d '{"queries":[{"package":{"name":"guzzlehttp/guzzle","ecosystem":"Packagist"},"version":"6.5.2"}]}' \
     | python3 -c "import sys,json; d=json.load(sys.stdin); print(list(d['results'][0]['vulns'][0].keys()))"

   # Run tests
   vendor/bin/phpunit tests/CveClientTest.php tests/PatchVelocityTest.php
   ```
6. **Bump version** in `config.yaml` and `mapping.toml`
7. **Commit:**
   ```
   skill-sync(api-data-verifier): v{old} → v{new} — {description}
   ```

### Reverse Sync (Code → Skill)

When a code fix changes API consumption behavior:

1. **Fix the PHP code** as normal
2. **Update the skill** — modify the relevant Step section, field map, or playbook
3. **Update `config.yaml`** if API URLs, parameters, or extraction paths changed
4. **Update `mapping.toml`** if new functions were added or signatures changed
5. **Bump version** in both `config.yaml` and `mapping.toml`
6. **Document the divergence:**
   ```
   reverse-sync note: {date} — {description of code fix}
   Skill updated to match corrected behavior.
   ```
7. **Commit** following the skill-sync convention

---

## API Change Detection

Monitor these APIs for upstream changes that would require a skill sync:

| API | Change type | Impact | Detection method |
|-----|-------------|--------|------------------|
| OSV batch | New fields added | Low — already fetch individually | Check response keys |
| OSV batch | Fields removed | None — only uses `id` | Check response keys |
| OSV individual | `published` removed | High — breaks `cve_published` | Check field presence |
| OSV individual | `affected` schema changed | High — breaks `fixed_version` | Check field structure |
| NVD | Rate limit tightened | Medium — may cause 403/429 | Check HTTP status |
| NVD | Response format changed | High — breaks field extraction | Check `.vulnerabilities` shape |
| WPVulnerability | API down | Medium — graceful fallback | Check `error` field |
| WP.org Info | Version format changed | Medium — breaks timestamp resolution | Check `.versions` value type |
| WP.org Download | Slug format changed | Low — returns 404 | Check HTTP status |

---

## Verification Checklist

After every sync:

- [ ] `skill_version` matches between `config.yaml` and `mapping.toml`
- [ ] All API URLs in `config.yaml` are reachable (curl each one)
- [ ] Field extraction paths in `config.yaml` match actual response JSON
- [ ] Every `impl_files` entry still exists and contains the referenced function
- [ ] Every `test_files` entry still passes
- [ ] No hardcoded values in `SKILL.md` — everything configurable is in `config.yaml`
- [ ] `mapping.toml` has no stale entries pointing to deleted files
- [ ] Commit message follows the skill-sync convention
