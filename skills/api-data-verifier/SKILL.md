---
name: api-data-verifier
description: >
  Manually query and verify the public REST APIs consumed by WP Insecure Dependency
  Scanner (OSV.dev, NVD, WPVulnerability, WordPress.org) using curl. Compare real
  API response shapes against what the PHP code expects to extract, identify missing
  or mismatched fields, and diagnose data-quality issues before they reach production
  scoring logic.
---

# API Data Verifier Skill

> **Boundary:** Human Input (external API data sources)
> **Input:** Plugin package list (name, version, slug) or ad-hoc package/query
> **Output:** Per-API verification report: response shape, field presence, mismatches

## Mission

This skill guides an AI agent through manually querying the five public REST APIs
that feed the WP Insecure Dependency Scanner, verifying that each API returns the
fields the PHP code expects to extract, and diagnosing data-quality gaps.

The scanner consumes vulnerability and version data from multiple sources. When
fields are missing or the response shape changes upstream, the scanner silently
produces empty values — leading to skipped patches, zero eligible CVEs, and broken
patch velocity scores. This skill catches those regressions by testing the APIs
directly with curl before the code is ever run.

---

## API Inventory

| # | API | Base URL | Purpose | Code Consumer |
|---|-----|----------|---------|---------------|
| 1 | OSV Batch | `https://api.osv.dev/v1/querybatch` | Discover vulnerabilities for Composer packages | `cve-client.php` → `query_osv()` |
| 2 | OSV Individual | `https://api.osv.dev/v1/vulns/{id}` | Fetch full vulnerability details | `cve-client.php` → `fetch_osv_vulns()` |
| 3 | NVD | `https://services.nvd.nist.gov/rest/json/cves/2.0` | CVE published dates, descriptions | `patch-velocity.php` → `query_nvd_for_plugin()` |
| 4 | WPVulnerability | `https://www.wpvulnerability.net/api/v1/vulnerability/plugin/{slug}/` | WordPress plugin CVE data | `patch-velocity.php` → `query_wpvulnerability_for_plugin()` |
| 5 | WordPress.org Plugin Info | `https://api.wordpress.org/plugins/info/1.0/{slug}.json` | Plugin version timestamps | `patch-velocity.php` → `fetch_plugin_versions()` |
| 6 | WordPress.org Downloads | `https://downloads.wordpress.org/plugin/{slug}.{version}.zip` | Download Last-Modified header | `patch-velocity.php` → `try_download_header_timestamp()` |

---

## Workflow

### Step 1 — Identify Target Packages

Before querying APIs, determine what packages/plugins to test. You can either:

**A. Use a known package** (quick smoke test):
```bash
PKG_NAME="guzzlehttp/guzzle"
PKG_VERSION="6.5.2"
PLUGIN_SLUG="woocommerce"
PLUGIN_FILE="woocommerce/woocommerce.php"
```

**B. Discover from the codebase** — read `plugins.json` for real-world mappings:
```bash
# From the project scripts directory
cat scripts/plugins.json | python3 -m json.tool | head -40
```

### Step 2 — Query OSV Batch API

The batch API is the primary discovery endpoint. It returns abbreviated vulnerability
summaries — NOT full vulnerability objects.

**Critical fact:** The batch response only contains `{id, modified}` per vulnerability.
It does NOT return `published`, `affected`, `summary`, `aliases`, or `database_specific`.

```bash
curl -s -X POST 'https://api.osv.dev/v1/querybatch' \
  -H 'Content-Type: application/json' \
  -d '{
    "queries": [{
      "package": {
        "name": "'"$PKG_NAME"'",
        "ecosystem": "Packagist"
      },
      "version": "'"$PKG_VERSION"'"
    }]
  }' | python3 -m json.tool
```

**Expected response shape:**
```json
{
  "results": [
    {
      "vulns": [
        {
          "id": "GHSA-xxxx-xxxx-xxxx",
          "modified": "2024-01-15T00:00:00Z"
        }
      ]
    }
  ]
}
```

**Fields the code needs but this API does NOT provide:**

| Field | Required by | Why it matters |
|-------|-------------|----------------|
| `published` | `osv_vuln_to_patch()` line 178 | Used as `cve_published` for patch velocity |
| `affected[].ranges[].events[].fixed` | `osv_vuln_to_patch()` lines 180-196 | Used as `fixed_version` for patch velocity |
| `summary` / `details` | `osv_vuln_to_patch()` lines 166-170 | Used as vulnerability description |
| `aliases` | `extract_cve_id()` lines 215-220 | Used to find CVE ID from GHSA IDs |
| `database_specific.severity` | `extract_osv_severity()` lines 226-228 | Used for severity classification |

**Verdict:** The batch API is ONLY useful for discovering which vulnerability IDs
exist. Every field the code needs requires a follow-up individual fetch.

### Step 3 — Query OSV Individual API

Fetch the full vulnerability object using the ID from the batch response:

```bash
# Extract the first vuln ID from the batch response, then fetch details
VULN_ID="GHSA-cwmx-hcrq-mhc3"  # replace with actual ID

curl -s "https://api.osv.dev/v1/vulns/$VULN_ID" | python3 -m json.tool
```

**Expected response shape (full object):**
```json
{
  "id": "GHSA-cwmx-hcrq-mhc3",
  "summary": "Cross-domain cookie leakage in Guzzle",
  "details": "### Impact\n...",
  "published": "2022-05-25T18:09:55Z",
  "modified": "2025-12-10T23:41:02.272273Z",
  "aliases": ["CVE-2022-29248"],
  "affected": [
    {
      "package": {
        "name": "guzzlehttp/guzzle",
        "ecosystem": "Packagist"
      },
      "ranges": [
        {
          "type": "ECOSYSTEM",
          "events": [
            {"introduced": "0"},
            {"fixed": "6.5.6"}
          ]
        }
      ]
    }
  ],
  "database_specific": {
    "severity": "HIGH",
    "cwe_ids": ["CWE-200"]
  }
}
```

**Field extraction checklist:**

| PHP code path | Field to check | curl/jq command |
|---------------|----------------|-----------------|
| `cve_published` | `.published` | `curl -s ... \| jq -r '.published'` |
| `fixed_version` | `.affected[0].ranges[0].events[] \| select(.fixed) \| .fixed` | `curl -s ... \| jq -r '.affected[0].ranges[0].events[] \| select(.fixed) \| .fixed'` |
| `cve_id` (from alias) | `.aliases[] \| select(startswith("CVE-"))` | `curl -s ... \| jq -r '.aliases[] \| select(startswith("CVE-"))'` |
| `severity` | `.database_specific.severity` | `curl -s ... \| jq -r '.database_specific.severity'` |
| `description` | `.summary // .details[:500]` | `curl -s ... \| jq -r '.summary'` |

**Verify that `published` is parseable by PHP `strtotime()`:**
```bash
# Good: ISO 8601 with Z suffix
echo "2022-05-25T18:09:55Z" | date -d @$(date -d "2022-05-25T18:09:55Z" +%s) 2>/dev/null

# Bad: missing published field (will cause cve_published = "")
curl -s "https://api.osv.dev/v1/vulns/$VULN_ID" | jq 'has("published")'
```

### Step 4 — Query NVD API

The NVD API provides published dates and descriptions for CVEs. It is used by
`patch-velocity.php` to enrich plugin vulnerability data.

```bash
PLUGIN_NAME="Elementor"  # Use the WordPress plugin display name, not slug

curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$PLUGIN_NAME'))")&resultsPerPage=2" \
  | python3 -m json.tool | head -80
```

**Expected response shape:**
```json
{
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2017-18596",
        "published": "2019-09-10T11:15:10.517",
        "descriptions": [
          {"lang": "en", "value": "The elementor plugin before 1.8.0 ..."}
        ]
      }
    }
  ]
}
```

**Field extraction checklist:**

| PHP code path | Field | jq command |
|---------------|-------|------------|
| `published_date` | `.vulnerabilities[0].cve.published` | `jq -r '.vulnerabilities[0].cve.published'` |
| `cve_id` | `.vulnerabilities[0].cve.id` | `jq -r '.vulnerabilities[0].cve.id'` |
| `english description` | `.vulnerabilities[0].cve.descriptions[] \| select(.lang=="en") \| .value` | see left |
| `fixed_version` | Extracted from description via regex patterns | see `patch-velocity.php` lines 661-668 |

**Important notes:**
- NVD does NOT provide `fixed_version` directly. It is extracted from the English
  description using regex patterns defined in `$version_patterns`.
- The keyword search uses the plugin **display name** (e.g. "Elementor"), not the slug.
- NVD may match CVEs for OTHER products that mention the plugin name in their description.
  The code filters these using `cve_matches_plugin()` and `cpe_matches_plugin()`.

**Check if NVD returns results for a given plugin:**
```bash
# Quick check — does NVD have anything for this plugin?
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=$(python3 -c "import urllib.parse; print(urllib.parse.quote('Wordfence Security'))")&resultsPerPage=1" \
  | jq '.totalResults'
```

### Step 5 — Query WPVulnerability API

The WPVulnerability API returns WordPress-specific plugin vulnerability data.

```bash
curl -s -H 'Accept: application/json' \
  -H 'User-Agent: codemedic-supplyscope' \
  "https://www.wpvulnerability.net/api/v1/vulnerability/plugin/$PLUGIN_SLUG/" \
  | python3 -m json.tool | head -60
```

**Expected response shape (success):**
```json
{
  "error": 0,
  "data": [
    {
      "title": "Plugin < 1.2.0 - XSS",
      "fixed_in": "1.2.0",
      "version_affected": "< 1.2.0",
      "source": [{"name": "NVD", "link": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"}]
    }
  ]
}
```

**Expected response shape (no data):**
```json
{
  "error": 1,
  "message": "Nothing here.",
  "data": null
}
```

**Field extraction checklist:**

| PHP code path | Field | jq command |
|---------------|-------|------------|
| `fixed_version` | `.data[0].fixed_in` | `jq -r '.data[0].fixed_in'` |
| `cve_id` (from source links) | `.data[0].source[].link` matched against `/cve[-\/](\d{4})-?(\d+)/i` | Manual check |
| `cve_id` (from title fallback) | `.data[0].title` matched against same regex | Manual check |
| `version_affected` | `.data[0].version_affected` | Used for `extract_fixed_version()` fallback |

**Known issues:**
- The API may return `error: 1` for plugins with no known vulnerabilities.
- The `fixed_in` field may be empty; the code falls back to regex extraction from
  `title + version_affected + affected_in`.
- CVE ID extraction tries `source[].link` first, then falls back to `title`.

### Step 6 — Query WordPress.org Plugin Info API

This API provides plugin version release timestamps, used to resolve a fixed_version
to a release date for patch velocity calculation.

```bash
curl -s "https://api.wordpress.org/plugins/info/1.0/$PLUGIN_SLUG.json" \
  | python3 -m json.tool | head -40
```

**Expected response shape (relevant subset):**
```json
{
  "versions": {
    "1.0.0": "2024-01-01T00:00:00Z",
    "1.0.1": {"last_updated": "2024-01-15T00:00:00Z"},
    "trunk": "..."
  }
}
```

**Field extraction checklist:**

| PHP code path | Field | jq command |
|---------------|-------|------------|
| version timestamp | `.versions["1.2.0"]` (string or object with `last_updated`) | `jq -r '.versions["1.2.0"]'` |

**Important notes:**
- Version values can be either a date string OR an object with `last_updated`.
- The code handles both formats (lines 358-372 of `patch-velocity.php`).
- The `trunk` entry is skipped.
- Results are cached via `set_transient()` for `DAY_IN_SECONDS`.

### Step 7 — Query WordPress.org Download Headers

The download URL is used to get the exact release timestamp of a specific plugin version.

```bash
curl -s -I "https://downloads.wordpress.org/plugin/$PLUGIN_SLUG.$PKG_VERSION.zip" \
  | grep -i 'last-modified'
```

**Expected response:**
```
Last-Modified: Mon, 10 Jun 2024 12:00:00 GMT
```

**Field extraction checklist:**

| PHP code path | Field | Expected format |
|---------------|-------|-----------------|
| `fix_release_ts` | `Last-Modified` header | `D, d M Y H:i:s T` (RFC 2822) |

**Known issues:**
- Returns 404 if the exact version string doesn't exist on wordpress.org.
- The code tries `Last-Modified` header first, then falls back to the Plugin Info API.

---

## Cross-API Verification

After querying each API individually, run these cross-checks to verify data consistency:

### Check 1: Batch vs Individual OSV Response

```bash
# Step A: Get batch response (abbreviated)
BATCH_IDS=$(curl -s -X POST 'https://api.osv.dev/v1/querybatch' \
  -H 'Content-Type: application/json' \
  -d '{"queries":[{"package":{"name":"'"$PKG_NAME"'","ecosystem":"Packagist"},"version":"'"$PKG_VERSION"'"}]}' \
  | jq -r '.results[0].vulns[]?.id')

echo "Batch returned these IDs: $BATCH_IDS"

# Step B: For each ID, fetch full details and check fields
for ID in $BATCH_IDS; do
  echo "--- $ID ---"
  curl -s "https://api.osv.dev/v1/vulns/$ID" | jq '{
    id: .id,
    has_published: has("published"),
    published: .published,
    has_affected: (.affected | length > 0),
    fixed_version: (.affected[0].ranges[0].events[]? | select(.fixed) | .fixed),
    has_summary: (.summary // "") != "",
    has_aliases: (.aliases | length > 0),
    severity: .database_specific.severity
  }'
done
```

### Check 2: OSV CVE IDs vs NVD Coverage

For each CVE ID found in OSV, verify NVD has a corresponding entry:

```bash
for CVE_ID in CVE-2022-29248 CVE-2022-31090; do
  echo "--- $CVE_ID ---"
  curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=$CVE_ID" \
    | jq '{
      id: .vulnerabilities[0].cve.id,
      published: .vulnerabilities[0].cve.published,
      total_results: .totalResults
    }'
done
```

### Check 3: WordPress.org Version Resolution

For a given fixed_version from OSV, verify WordPress.org can resolve it:

```bash
FIXED_VERSION="6.5.6"

# Try download header
echo "=== Download Header ==="
curl -s -I "https://downloads.wordpress.org/plugin/$PLUGIN_SLUG.$FIXED_VERSION.zip" \
  | grep -i 'last-modified\|HTTP/'

# Try plugin info API
echo "=== Plugin Info ==="
curl -s "https://api.wordpress.org/plugins/info/1.0/$PLUGIN_SLUG.json" \
  | jq --arg v "$FIXED_VERSION" '.versions[$v] // "NOT FOUND"'
```

---

## Diagnostic Playbooks

### Playbook A: All OSV Patches Missing `fixed_version` AND `cve_published`

**Symptom:** Log shows `Skipped: missing_fixed_version+missing_cve_published:N`

**Root cause:** The batch API (`/v1/querybatch`) only returns `{id, modified}`.
The code must fetch full details via `/v1/vulns/{id}` for each vulnerability.

**Verification:**
```bash
# Confirm batch response lacks these fields
curl -s -X POST 'https://api.osv.dev/v1/querybatch' \
  -H 'Content-Type: application/json' \
  -d '{"queries":[{"package":{"name":"guzzlehttp/guzzle","ecosystem":"Packagist"},"version":"6.5.2"}]}' \
  | jq '.results[0].vulns[0] | keys'

# Expected: ["id", "modified"] — no "published", no "affected"

# Confirm individual response has them
curl -s "https://api.osv.dev/v1/vulns/$(curl -s -X POST 'https://api.osv.dev/v1/querybatch' \
  -H 'Content-Type: application/json' \
  -d '{"queries":[{"package":{"name":"guzzlehttp/guzzle","ecosystem":"Packagist"},"version":"6.5.2"}]}' \
  | jq -r '.results[0].vulns[0].id')" \
  | jq 'has("published"), has("affected")'

# Expected: true, true
```

**Fix location:** `free/includes/cve-client.php` → `query_osv()` must call
`fetch_osv_vulns()` after the batch query.

### Playbook B: NVD Returns Zero Results for a Plugin

**Symptom:** `populate_from_plugin_slugs()` produces no velocity data.

**Verification:**
```bash
# Check if NVD has anything at all
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=$(python3 -c "import urllib.parse; print(urllib.parse.quote('WORDPRESS PLUGIN SLUG'))")&resultsPerPage=5" \
  | jq '.totalResults'

# Check with display name instead
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=$(python3 -c "import urllib.parse; print(urllib.parse.quote('Plugin Display Name'))")&resultsPerPage=5" \
  | jq '.totalResults'
```

**Common causes:**
- Plugin name doesn't appear in any CVE descriptions
- Plugin is too new or too niche for NVD tracking
- NVD rate limiting (check for HTTP 403/429)

### Playbook C: WPVulnerability API Returns Errors

**Symptom:** `query_wpvulnerability_for_plugin()` returns empty array.

**Verification:**
```bash
curl -s -H 'Accept: application/json' -H 'User-Agent: codemedic-supplyscope' \
  "https://www.wpvulnerability.net/api/v1/vulnerability/plugin/$PLUGIN_SLUG/" \
  | jq '.error, .message'
```

**Common causes:**
- API is down or rate limiting (`error: 1`)
- Plugin slug doesn't match WPVulnerability's naming convention
- Plugin has no known vulnerabilities in their database

### Playbook D: WordPress.org Can't Resolve Fixed Version

**Symptom:** `get_version_release_timestamp()` returns null; `calculate_patch_time()`
returns null; CVE is not counted in velocity scores.

**Verification:**
```bash
# Check if the exact version exists
curl -s -I "https://downloads.wordpress.org/plugin/$PLUGIN_SLUG.$FIXED_VERSION.zip" \
  | head -1

# Check what versions ARE available
curl -s "https://api.wordpress.org/plugins/info/1.0/$PLUGIN_SLUG.json" \
  | jq '.versions | keys | sort | .[0:10]'
```

**Common causes:**
- Fixed version uses a different format than WordPress.org (e.g. `v6.5.6` vs `6.5.6`)
- Plugin is not hosted on wordpress.org (premium/private)
- Version was removed from the repository

---

## Field Extraction Reference

Quick reference for what each API field maps to in the PHP code:

### OSV Individual Response → `osv_vuln_to_patch()`

| Response field | PHP variable | Code location |
|----------------|--------------|---------------|
| `.id` | `$cve_id` (fallback) | `cve-client.php:172-173` |
| `.aliases[]` starting with `CVE-` | `$cve_id` (primary) | `cve-client.php:215-220` |
| `.published` | `$cve_published` | `cve-client.php:178` |
| `.summary` | `$description` | `cve-client.php:166-167` |
| `.details[:500]` | `$description` (fallback) | `cve-client.php:168-169` |
| `.affected[].ranges[].events[].fixed` | `$fixed_version` | `cve-client.php:187-188` |
| `.database_specific.severity` | `$severity` | `cve-client.php:226-228` |

### NVD Response → `query_nvd_for_plugin()`

| Response field | PHP variable | Code location |
|----------------|--------------|---------------|
| `.cve.id` | `$cve_id` | `patch-velocity.php:775` |
| `.cve.published` | `$published` | `patch-velocity.php:733` |
| `.cve.descriptions[].value` (lang=en) | `$english_desc` | `patch-velocity.php:738-743` |
| extracted from description | `$fixed_version` | `patch-velocity.php:781` |

### WPVulnerability Response → `query_wpvulnerability_for_plugin()`

| Response field | PHP variable | Code location |
|----------------|--------------|---------------|
| `.data[].fixed_in` | `$fixed_in` | `patch-velocity.php:458` |
| `.data[].title` | `$title` (CVE ID extraction) | `patch-velocity.php:478-481` |
| `.data[].source[].link` | CVE ID source | `patch-velocity.php:468-476` |
| `.data[].version_affected` | fallback for `extract_fixed_version()` | `patch-velocity.php:464` |

---

## When to Use

| Scenario | Use this skill |
|----------|---------------|
| Debugging why patch velocity shows 0 eligible CVEs | Yes — start with Playbook A |
| Verifying a new API endpoint before coding | Yes — add to API Inventory, run Step 2-6 |
| Investigating API response format changes | Yes — run Cross-API Verification checks |
| Before releasing a version that touches CVE parsing | Yes — run all Playbooks |
| CI/CD pre-release data quality gate | Yes — extract curl commands into test scripts |

---

## Related Skills

- `skills/api-data-verifier/SKILL_SYNC.md` — maps this skill's verification steps to downstream PHP code locations
