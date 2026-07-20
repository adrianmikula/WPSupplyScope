# Patch Velocity Evaluation and Implementation Gaps

## Goal

Calculate how fast WordPress plugin authors publish a new version with either patched plugin code, or upgraded dependencies, when a CVE is released. The metric should be expressed as **CVE disclosure date → patch release date** (in hours), with a badge indicating maintainer responsiveness.

## Current State

Patch velocity is working for at least one plugin (Everest Forms) but not for others. This is not a bug — it is a data-quality and matching problem. This document evaluates the implementation against the goal and identifies specific gaps.

### What Works Now

1. **WordPress.org download HEAD request** (`try_download_header_timestamp`) — verified reliable for all official plugins. Returns an accurate `Last-Modified` timestamp for any released zip.
2. **NVD as CVE disclosure source** — reliably returns `published` dates and description text for WordPress-related CVEs.
3. **Timestamp math** (`calculate_patch_time`, `calculate_scores`) — correctly computes median and max hours, handles timezone properly, and clamps negative values to 0.

### Why Everest Forms Shows a Score

`populate_from_plugin_slugs()` queries NVD using the plugin's display name (`Everest Forms`). A CVE in NVD happened to contain that exact string in its English description, the regex matched a version pattern, and the WordPress.org HEAD request returned `200` with a `Last-Modified` header. All three gates passed, so `calculate_scores()` produced a median.

### Why Other Active Plugins Show No Score

| Plugin | Likely reason for no score |
|---|---|
| All in one Favicon | NVD descriptions for this plugin (if they exist) use different casing or wording ("All in One Favicon" vs "All in one Favicon"); or the `before X.Y.Z` regex does not match the CVE description format |
| Download Manager | NVD description may not include the exact plugin name, or uses phrasing like "affected versions through X.Y.Z" which the current regex misses |
| JWT Authentication for WP-API | name/slug mismatch with how NVD titles the CVE |
| Ultimate WordPress Auction Plugin | NVD description may use "Ultimate Auction" or different wording |
| Ultimate Auction For WooCommerce | same as above, plus WooCommerce suffix can split matching |

The root cause is a **three-gate eligibility filter** in `populate_from_plugin_slugs()` → `query_nvd_for_plugin()`:
1. NVD `keywordSearch` must match the plugin name or slug in the CVE description text.
2. The description must contain `before X.Y.Z` or `fixed in X.Y.Z` for the version regex to capture a fixed version.
3. The WordPress.org download HEAD request for that fixed version must return `200` + `Last-Modified`.

Any gate failing silently returns an empty result.

### How the Current Math Maps to the Goal

```
CVE published (NVD)
       |
       v
Fixed version extracted from CVE description (brittle regex)
       |
       v
Patch release timestamp (WordPress.org download HEAD)
       |
       v
Velocity hours = patch_release_ts - cve_published_ts
       |
       v
Median / max per plugin → badge
```

This math **is correct** for the goal. The problem is upstream data matching, not the calculation.

## Gap Analysis

### Gap 1 — NVD Description Matching Is Unreliable

**Current behavior:** `query_nvd_for_plugin()` does `keywordSearch={plugin display name}` and then requires `stripos(description, plugin_name)` to match.

**Why this fails:**
- NVD descriptions often say "the **X** plugin" where X is a shorthand, not the full display name.
- Hyphens, spacing, and capitalization in display names (`All in one Favicon`) don't match how authors write the CVE (`All-in-One Favicon`).
- Multi-word plugins may match false positives that are unrelated.
- Some CVEs list the author name instead of the plugin name.

**Impact:** Most real CVEs for a plugin are silently dropped before any other logic runs.

**Fix direction:**
- Use WordPress.org's plugin slug as the canonical identifier, not the display name.
- Build a curated `slug → known_name_aliases[]` mapping in code or a JSON file.
- Add CPE-based matching: query NVD for `cpeNamePrefix=cpe:2.3:a:*:wordpress-plugin:*` + `keywordSearch=plugin_name`, then match the `plugins` array in the CPE against the slug.
- Fuzzy-match multiple tokens, not the full display name string.

### Gap 2 — Fixed Version Extraction Regex Is Too Narrow

**Current behavior:** Matches only `before X.Y.Z` and `fixed in X.Y.Z`.

**Why this fails:**
- Real CVE descriptions use many more patterns:
  - "versions **up to** and including X.Y.Z"
  - "X.Y.Z and **earlier**"
  - "affected versions **through** X.Y.Z"
  - "Fixed in version X.Y.Z" (capitalization)
  - "patched in commit..."
  - Some descriptions only mention a CWE, not a version.
- `stripos` returns the wrong substring for version numbers that include prerelease tags like `5.1.2-rc.1`.
- Some WordPress.org plugins encode versions as `5.1` or `5` (major-only), which the `\d+(?:\.\d+)+` regex requires at least two dot-segments.

**Impact:** Even when NVD returns the right CVE, `fixed_version` is empty string, and `calculate_patch_time()` is never called.

**Fix direction:**
- Add regex patterns for: `up to\s+(\d+(?:\.\d+)+)`, `through\s+(\d+(?:\.\d+)+)`, `earlier\s+than\s+(\d+(?:\.\d+)+)`, `version\s+(\d+(?:\.\d+)+)`, `prior\s+to\s+(\d+(?:\.\d+)+)`.
- Accept `major.minor` only variants in version normalization.
- If no fixed version is found, still record the CVE as "no fix known" for trend/tracking.

### Gap 3 — Dependency (Composer) Patch Velocity Is Not Implemented

**Current behavior:** `populate_from_plugin_slugs()` only queries NVD for WordPress plugin CVEs. Composer package CVEs from OSV do not contribute to patch velocity because `fixed_version` and `cve_published` are missing in OSV responses.

**Goal mismatch:** The goal explicitly says "publish a new version with... upgraded dependencies." Current patch velocity only measures plugin-code fix time, not dependency upgrade time.

**Fix direction:**
- When a Composer package has an OSV CVE with `affected[].ranges[].events[].fixed`, treat that as the fixed version.
- Map `published` from the OSV `vuln.published` field.
- For dependency patches, the "plugin code" is already updated (it is a `vendor/` update), so the timestamp is the WordPress.org plugin release that bumped the dependency.

### Gap 4 — WordPress.org Duration / Range Versions Not Normalized

**Current behavior:** `free/codemedic-supplyscope.php:180` does:
```php
preg_replace( '/^(\d+\.\d+\.\d+).*$/', '$1', $version )
```

This strips `-rc.1`, `-beta.1`, etc., but only when the version has three segments. Versions like `5.1` stay as `5.1`.

**Impact:**
- WordPress.org download HEAD uses the exact version string. For `5.1-rc.1` the zip exists, but our code would try `5.1` which may not have a zip or may have a different release date.
- This causes silent mismatches when comparing OSV/Packagist versions against WordPress.org download URLs.

**Fix direction:** Normalize to exactly what WordPress.org download URLs expect. The download URL is `https://downloads.wordpress.org/plugin/{slug}.{version}.zip`, and the version string must match exactly (including dashes and dots).

### Gap 5 — Slug vs. Display Name Mismatch in Score Persistence

**Current behavior:**
- `record_cve( $plugin_slug, ... )` scores are grouped by `$plugin_slug` (the slug).
- UI `render_page()` iterates `$plugin_data` keyed by `plugin_file` (e.g., `everest-forms/everest-forms.php`), and calls `get_velocity_badge( dirname( $plugin_file ) )`.
- This means the slug (`everest-forms`) must match exactly between `record_cve` and UI lookup.

This actually works correctly for WordPress.org plugins, but breaks if:
- A plugin is multisite-installed in a custom path.
- The same plugin is installed with a different directory name.
- The `active_plugins` list reports a different `dirname` than what NVD or `get_plugins()` returns.

**Fix direction:** Normalize all path → slug lookups through a single helper that strips leading `wp-content/plugins/` and takes the first directory component reliably.

### Gap 6 — No Fallback When NVD Returns No Data

**Current behavior:** If NVD keyword search returns 0 vulnerabilities, the plugin gets no score. There is no second data source.

**Fix direction:** Add a secondary CVE source (e.g., WPScan API or Wordfence Intelligence API) with a lower rate-limit budget, and merge the results. Alternatively, query OSV with a `Packagist` ecosystem fallback even when the plugin itself has no `installed.json`, to catch dependency-only CVEs (even if `fixed_version` is missing).

## Proposed Priority Order

| Priority | Gap | Effort | Value |
|---|---|---|---|
| P0 | Gap 1: better CVE-to-plugin matching | Medium | Unblocks 60-80% of plugins |
| P0 | Gap 2: fixed-version regex expansion | Low | Unblocks another 10-20% |
| P1 | Gap 3: Composer dependency velocity | Medium | Completes the stated goal |
| P2 | Gap 4: version normalization | Low | Removes false negatives |
| P2 | Gap 6: secondary CVE source | Medium | Coverage for plugins NVD misses |
| P3 | Gap 5: slug normalization hardening | Low | Defensive correctness |

## Recommended Next Implementation

Based on the original "Approach A + B" in the old doc (which remains valid for timestamp resolution), the implementation should:

1. **Keep** `try_download_header_timestamp()` — it works and is verified.
2. **Replace** `query_nvd_for_plugin()` keyword search with:
   - CPE name matching via `cpeNamePrefix` for WordPress plugins.
   - A curated `plugin-slug → name-aliases[]` lookup table.
   - Multi-word token matching instead of full display name `stripos`.
3. **Expand** version regex in `classify_single()` (for OSV) and `query_nvd_for_plugin()`:
   - Add: `up to\s+(\d+(?:\.\d+)+)`, `through\s+(\d+(?:\.\d+)+)`, `version\s+(\d+(?:\.\d+)+)`, `prior to\s+(\d+(?:\.\d+)+)`, `earlier than\s+(\d+(?:\.\d+)+)`.
4. **Add** a Composer patch-velocity path that ties OSV `affected[].ranges[].events[].fixed` to the WordPress.org plugin release date that bumped that dependency version.
5. **Store** per-CVE records in the velocity log (current code stores aggregated scores only). This enables re-calculating trends without re-querying NVD.

## Timeline Estimate

- Gap 1 + Gap 2 + Gap 4: 1-2 days of implementation + test writing.
- Gap 3 (Composer dependency velocity): 2-3 days (requires correlating `vendor/composer/installed.json` versions across scans, and mapping package names to plugin files).
- Gap 6 (secondary CVE source): 1-2 days.

Bringing the patch velocity from "works for Everest Forms by luck" to "works for 80%+ of active plugins" is achievable in roughly a week.
