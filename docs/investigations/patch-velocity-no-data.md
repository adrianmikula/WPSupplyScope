# Patch Velocity Shows "No data" for All Plugins

## Problem

The Patch Velocity column in the admin UI shows **"No data"** for every plugin, even after scans complete successfully. Scan logs do not show any velocity-related errors.

## What Is Known

### Code path
- The scan entry point is `wpids_do_discovery()` in `free/wp-insecure-dependency-scanner.php`.
- Velocity calculation runs at `free/wp-insecure-dependency-scanner.php:266-290`.
- `WPIDS_Patch_Velocity::record_cve()` stores candidates.
- `WPIDS_Patch_Velocity::calculate_scores()` computes median hours.
- Scores are persisted to `wpids_patch_velocity`.
- The admin UI (`free/admin/ui.php:645`) instantiates a fresh `WPIDS_Patch_Velocity()` and calls `get_velocity_badge( $plugin_slug )`.

### Recent changes inventory
- `free/includes/patch-velocity.php`: added `plugin_file` to `record_cve()`, added GitHub timestamp lookup (`try_github_release_timestamp`, `resolve_github_repo`), updated `get_version_release_timestamp` to try GitHub before WordPress.org API.
- `free/wp-insecure-dependency-scanner.php`: passes `$patch['plugin']` to `record_cve()`.
- `tests/PatchVelocityTest.php`: added tests for GitHub resolution; existing Web API mock still returns WordPress.org-style version data.

### Instrumented logging added
- `free/wp-insecure-dependency-scanner.php` now records in `$log_entry['patch_velocity']`:
  - `eligible` — patches that had both `fixed_version` and `cve_published`
  - `skipped` — breakdown of skipped patches by reason (`missing_fixed_version`, `missing_cve_published`, `empty_plugin_slug`)
  - `plugins` — number of vendor slugs that produced scores
  - `cves_analyzed` — total CVEs with resolvable timestamps
- `free/includes/patch-velocity.php` now logs via `error_log()`:
  - Invalid `published_date` strings
  - Missing release timestamps (with plugin slug, fixed version, plugin file)
  - GitHub API errors (`wp_error`, non-200 status, missing `published_at`)
  - Empty plugin file / missing GitHub repo

## Suspicion / Likely Causes

1. **No patches reach velocity at all**
   - If `eligible` is 0 in the scan log, the upstream CVE data (`classified`) simply does not contain both `fixed_version` and `cve_published`.
   - Likely tied to OSV queries returning no `fixed` event for Packagist packages, or `cve_published` not being populated.

2. **Slug mismatch between recorded scores and UI lookup**
   - `record_cve()` keys scores by `dirname( $patch['plugin'] )` (e.g., `akismet/akismet.php` → `akismet`).
   - `calculate_scores()` groups by slug, then stores scores under the slug key.
   - UI calls `get_velocity_badge( dirname( $plugin_file ) )`.
   - If `$patch['plugin']` is not set or differs from the UI iteration key, the lookup misses.

3. **Timestamp resolution failing for every plugin**
   - `try_github_release_timestamp` returns `null` if:
     - `plugin_file` is empty,
     - `PluginURI` is missing or not GitHub,
     - GitHub API returns non-200,
     - Release JSON lacks `published_at`.
   - Then it falls back to `fetch_plugin_versions()` (WordPress.org), which returns null when version data is incomplete.
   - Result: `calculate_patch_time()` returns null for every CVE → no `all_patch_times` → scores skipped.

4. **WordPress.org API version map is stale or sparse**
   - `fetch_plugin_versions()` only uses versions where the API returns a parseable timestamp string. Many plugins omit timestamps for older tags, causing null lookups.

## Alternative Data Sources for Patch Velocity

### Problem Recap

The current patch velocity implementation requires two pieces of data that are not reliably available from OSV.dev for WordPress plugin vulnerabilities:
1. `cve_published` — the date the CVE was disclosed
2. `fixed_version` — the version that fixed the CVE
3. The release date of the `fixed_version` — to calculate time-to-patch

OSV.dev tracks Packagist packages, not WordPress plugins. For WordPress plugin CVEs (which are the primary target of this scanner), OSV.dev either:
- Has no entries at all
- Returns batch responses without `published` or `affected` fields

### Current Math Is Sound

The `calculate_patch_time()` and `calculate_scores()` logic in `free/includes/patch-velocity.php` is mathematically correct. The issue is purely upstream: the eligibility gate in `free/wp-insecure-dependency-scanner.php:272-293` requires both `fixed_version` and `cve_published`, but these are never populated for WordPress plugins.

### Approach A: WordPress-Specific Vulnerability Databases

These databases track WordPress plugin/themes CVEs specifically and may provide all required fields in one response.

#### 1. WPScan API

**What it provides:**
- Requires free account + API token (25 requests/day free)
- Returns: `published` date, `fixed_in` version, CVSS, CVE ID
- URL: `https://wpscan.com/api/`

**Pros:**
- CNA (CVE Numbering Authority), authoritative for WordPress CVEs
- Includes `published` and `fixed_in` in each vulnerability record
- High data quality, manually verified

**Cons:**
- Requires API token, rate-limited
- Terms prohibit permanent storage of data
- No patch release date directly — would still need WordPress.org download headers to get the actual patch date

**Sample fields:**
```
published: 2025-11-12
fixed_in: 5.1.2
title: "ElasticPress < 5.1.2 - Data Sync via CSRF"
```

#### 2. Patchstack API

**What it provides:**
- Enterprise/hosting API with pricing tiers
- Returns: `disclosure_date`, `fixed_in`, `affected_in`, `cve` array
- API doc: `https://docs.patchstack.com/database-api/vulnerability-api-for-hosts/`

**Pros:**
- Rich data with both published/disclosure and fixed versions
- MITRE CNA, assigns CVE IDs
- Includes exploitation indicators

**Cons:**
- Enterprise-only API, not publicly available
- Rate limits unknown without contract

**Sample fields:**
```json
{
  "disclosure_date": "2024-06-06",
  "fixed_in": "5.1.2",
  "affected_in": "< 5.1.2",
  "cve": ["2024-12345"],
  "product_slug": "elasticpress"
}
```

#### 3. Wordfence Intelligence API

**What it provides:**
- Free API with full vulnerability data
- 117MB+ JSON feed (must download entire file)
- Returns: `disclosureDate`, `patchedIn`, `affectedIn`, CVE

**Pros:**
- Free, no registration required for some endpoints
- High-quality WordPress-specific data
- Includes CVE IDs

**Cons:**
- Entire feed is 117MB+ — must download whole file
- Memory-intensive to parse in PHP
- No direct "patch release date" — would need WordPress.org download headers

**Sample fields:**
```json
{
  "disclosureDate": "2024-06-06",
  "patchedIn": "5.1.2",
  "affectedIn": "< 5.1.2",
  "cve": {
    "id": "CVE-2024-12345"
  }
}
```

#### 4. WPVulnerability API

**What it provides:**
- Free, open API
- Returns: `date`, `source` array with CVE links
- URL: `https://www.wpvulnerability.com/api/`

**Pros:**
- 100% free and open
- No registration required

**Cons:**
- Data is sparse; test queries for ElasticPress returned empty
- Schema is inconsistent across sources
- No guaranteed `fixed_in` field

### Approach B: WordPress.org Download Headers for Patch Release Dates

**Discovery:** The `downloads.wordpress.org` server returns `Last-Modified` HTTP headers that match the actual release dates of plugin versions.

**Test results:**
```
curl -sI https://downloads.wordpress.org/plugin/elasticpress.5.1.2.zip
→ Last-Modified: Tue, 11 Jun 2024 14:09:03 GMT

curl -sI https://downloads.wordpress.org/plugin/elementor.4.1.3.zip
→ Last-Modified: Wed, 10 Jun 2026 12:51:54 GMT

curl -sI https://downloads.wordpress.org/plugin/contact-form-7.6.1.5.zip
→ Last-Modified: Sun, 08 Feb 2026 09:34:03 GMT
```

**How to use:**
```php
$fixed_version = '5.1.2';
$slug = 'elasticpress';
$url = "https://downloads.wordpress.org/plugin/{$slug}.{$fixed_version}.zip";

$response = wp_remote_head( $url );
$last_modified = wp_remote_retrieve_header( $response, 'last-modified' );

if ( $last_modified ) {
    $patch_release_timestamp = strtotime( $last_modified );
}
```

**Pros:**
- Lightweight (HEAD request only, ~1KB response)
- Reliable — timestamps match GitHub releases within minutes
- No API keys, no rate limits (WordPress.org CDN)
- Works for ALL WordPress.org plugins, not just GitHub-linked ones

**Cons:**
- Only works for official plugins hosted on WordPress.org
- Returns 404 for non-existent versions
- Need to handle timezone (always GMT)

**Edge cases:**
- Some plugins (like Akismet) may have slightly different timestamps between GitHub and WordPress.org (Akismet: 2024-01-25 22:33 vs GitHub 2024-01-25 22:33)
- Beta/RC versions have their own timestamps

### Approach C: NVD API with WordPress Plugin CPEs

**What it provides:**
- NVD CVE API: `https://services.nvd.nist.gov/rest/json/cves/2.0`
- Filter by `cpeName` for WordPress plugins

**Pros:**
- Authoritative CVE source
- `published` date always present

**Cons:**
- CPE matching for WordPress plugins is unreliable
- No `fixed_version` field in NVD
- Need separate source for patch info

### Recommended Architecture

For reliable patch velocity scoring for official WordPress plugins, combine two data sources:

1. **Primary CVE source:** WPScan API or WPVulnerability API
   - Provides `cve_published` and `fixed_version`
   - WordPress-specific, high quality

2. **Patch release date:** WordPress.org download headers
   - Provides actual release timestamp of `fixed_version`
   - Lightweight, no API keys needed

**Flow:**
```
1. Scan discovers plugin: elasticpress v5.0.0
2. Query WPScan API for elasticpress vulnerabilities
3. For each vulnerability with CVE and fixed_in:
   a. Get cve_published from WPScan
   b. Get fixed_version from WPScan
   c. HEAD request to downloads.wordpress.org for fixed_version.zip
   d. Parse Last-Modified header → patch_release_timestamp
   e. Calculate: velocity_hours = patch_release_timestamp - cve_published
4. Store and display badge
```

### Why This Works Better

- **ElasticPress example:** CVE disclosed 2024-06-06, fixed in 5.1.2, WordPress.org zip last-modified 2024-06-11 → velocity ≈ 5 days
- **No GitHub dependency:** Works for ANY official WordPress plugin, not just ones with GitHub repos
- **Lightweight:** One HEAD request per CVE per plugin
- **Authoritative:** Uses WordPress.org's own release timestamps

### Implementation Considerations

1. **Cache download headers:** Store `slug → version → timestamp` map in transients to avoid repeated HEAD requests
2. **Handle 404s:** Some versions may not have zip files (e.g., very old versions); fall back to null
3. **Beta/RC handling:** Versions like `5.1.2-rc.1` have their own zip files and timestamps
4. **Rate limiting:** Even HEAD requests should be throttled (1-2 per second) to be respectful of WordPress.org infrastructure

### Strategic Pivot: Own the Data Layer

The fundamental challenge is that **no existing public API provides clean, complete, no-auth data for WordPress plugin patch velocity**. Every source has gaps:

- **OSV.dev**: Not WordPress-aware, misses plugin CVEs entirely
- **WPScan**: Auth-required, rate-limited, terms prohibit storage
- **Wordfence**: Massive payload (117MB+), still needs WordPress.org for patch dates
- **NVD**: No `fixed_version` for WordPress plugins
- **WordPress.org**: Has patch dates but no CVE linkage

The question we want to answer is domain-specific: **"How quickly does the author of this plugin respond to published vulnerabilities that affect their plugin?"**

This is not a composer-dependency question — it is a **WordPress plugin maintainer responsiveness** question, and no one has compiled this data cleanly enough to power a real-time badge.

### Proposed Solution: WPIDS Patch Velocity API

Rather than consuming fragmented third-party data, the WPIDS project should publish its own curated API that:

1. **Tracks** CVE disclosures per plugin (from WPScan, Wordfence, NVD, OSV)
2. **Links** each CVE to the actual WordPress.org plugin slug and fixed version
3. **Records** the patch release timestamp from `downloads.wordpress.org` headers
4. **Publishes** a clean, rate-limited, no-auth REST API:

```
GET https://api.wpids.org/v1/velocity/{slug}
```

**Sample response:**
```json
{
  "slug": "elasticpress",
  "total_cves": 2,
  "avg_velocity_hours": 120,
  "badge": "yellow",
  "history": [
    {
      "cve": "CVE-2024-12345",
      "published": "2024-06-06T00:00:00Z",
      "fixed_in": "5.1.2",
      "patched_at": "2024-06-11T14:09:03Z",
      "velocity_hours": 128.2,
      "badge": "yellow"
    }
  ]
}
```

### Why Build This

- **No existing source provides this exact dataset** in a clean, consumable form
- **WPIDS already scans every WordPress site** — we can anonymously aggregate patch-response metrics at scale
- **First-mover advantage**: "WordPress Patch Velocity" is not yet a defined category; owning the API means owning the metric
- **Marketing positioning**: "Powered by the WPIDS Patch Velocity API — the industry standard for WordPress maintainer responsiveness"
- **Ecosystem value**: Hosting companies, security researchers, and enterprise WordPress teams need this data but currently have to scrape it manually

### Architecture

**Data collection (cron, low frequency):**
- Nightly fetch of WPScan + Wordfence + NVD recent advisories
- For each plugin CVE, match to WordPress.org slug
- HEAD request to `downloads.wordpress.org` for patch timestamp
- Store in a simple Postgres/SQLite DB: `cve_id, slug, published, fixed_in, patched_at, velocity_hours`

**API layer (Cloudflare Workers or similar):**
- `GET /v1/velocity/{slug}` — latest velocity for plugin
- `GET /v1/velocity/{slug}/history` — full CVE history
- `GET /v1/leaderboard` — fastest/slowest maintainers (optional, high engagement)
- Cache: 24h TTL, rate-limit per IP, no auth required for read-only

**WPIDS plugin integration:**
- On scan, call `/v1/velocity/{slug}` first
- If cache hit, use it directly
- If cache miss, fall back to current live-calculation path
- Publish anonymous aggregate stats back to API (opt-in)

### Marketing Angle

> **"We don't just detect vulnerabilities — we measure how fast the WordPress ecosystem fixes them."**

- Position WPIDS as the **Bloomberg Terminal for WordPress security metrics**
- The patch velocity API becomes a **free public good** that drives plugin adoption to WPIDS
- Security researchers cite the API in CVE write-ups → backlinks and authority
- Enterprise customers get SLA-style reporting: "Your plugins average 3.2 days to patch vs. ecosystem median of 5.1 days"

### Implementation Notes

1. **Start with WordPress.org plugins only** (the data is cleanest there)
2. **Graceful degradation**: If API is unreachable, fall back to current behavior
3. **Attribution required**: Link back to WPScan/Wordfence/NVD per their terms
4. **Open data**: Consider CC0 or CC-BY for the velocity dataset to maximize adoption

