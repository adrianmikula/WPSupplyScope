# Performance Improvements — Background Task Offloading

## Overview

The scanner currently performs heavy I/O operations (API calls, database writes, email notifications) synchronously during page loads. This blocks the user's HTTP response until every operation completes, leading to timeouts, poor UX, and unnecessary resource contention.

Offloading these tasks to a background processing system would allow the page to respond instantly while the heavy work completes asynchronously.

---

## TD-14: Synchronous API Calls Block Main Request Thread

**Severity:** 🟡 Medium | **Category:** Cat 22 — Performance / Blocking I/O | **Chain:** Chain-amplifier

### Description

All outbound HTTP requests — CVE database lookups, patch manifest fetches, telemetry reports, stability checks, soak-timer queries, canary group assignments — are made synchronously during the main request lifecycle. If any upstream API is slow or unresponsive, the user's page hangs until the timeout expires.

### Affected Flows

| Operation | Impact |
|-----------|--------|
| CVE manifest fetch (`cve-client.php`) | Blocks admin page load waiting for OSV.dev response |
| Telemetry submission (`telemetry.php`) | Blocks admin page load on every scan |
| Stability/soak/canary lookups | Blocks patch decision during admin request |
| Email notifications | Blocks response until `wp_mail()` completes |

### Recommended Fix

Introduce a background processing library and migrate synchronous calls to queue-based jobs:

1. **Action Scheduler** (built into WooCommerce, also available as standalone library) — stores jobs in the WordPress database and processes them via WP-Cron or dedicated worker.
2. **WP Background Processing** ([`wp-background-processing`](https://github.com/deliciousbrains/wp-background-processing)) — lighter alternative that spawns background HTTP requests to process batches.

**Implementation sketch:**

```php
// Instead of:
$result = wp_remote_get( $api_url );
process_result( $result );

// Use:
as_enqueue_async_action( 'wpids_fetch_cve_manifest', [ $api_url ] );
// Response returns immediately; processing happens in background
```

**Migration priority:**
1. Telemetry submission (fire-and-forget, no dependency on result)
2. CVE manifest fetch (can be cached; background refresh on cache expiry)
3. Email notifications (non-critical path)
4. Stability/soak/canary lookups (need careful design — current code uses responses to gate patch application)

---

## TD-15: No Queue Management for Batch Operations

**Severity:** 🟡 Medium | **Category:** Cat 22 — Performance / Queue Management | **Chain:** Chain-amplifier

### Description

When the scanner processes many plugins (e.g., a site with 100+ plugins), it performs discovery, hash computation, and API calls for every plugin in a single request. This creates:
- **Memory spikes:** All results held in memory until processing completes
- **Timeouts:** PHP max_execution_time exceeded on large sites
- **Disk thrashing:** Simultaneous reads/writes to the filesystem for hash computation
- **Database lock contention:** Multiple option updates in a single request

### Recommended Fix

Implement batch queue processing:

1. **Queue individual work items** — each plugin scan is a separate job in the queue
2. **Process in batches** — Action Scheduler processes N items per cron tick (default 25)
3. **Respect server limits** — jobs that exceed memory or time are retried with smaller batches
4. **Progress tracking** — admin UI shows how many items remain in the queue

```php
// Enqueue one job per plugin
foreach ( $active_plugins as $plugin ) {
    as_enqueue_async_action( 'wpids_scan_plugin', [
        'slug'    => $plugin['slug'],
        'version' => $plugin['version'],
    ] );
}
```

| Benefit | Detail |
|---------|--------|
| Non-blocking execution | User's page loads instantly; work happens in separate HTTP requests or CLI processes |
| Memory safety | Each batch is a fresh PHP process; memory is released between batches |
| Timeout resilience | Batches stay within PHP's `max_execution_time` |
| Failure isolation | One plugin scan failure doesn't kill the entire discovery run |
| Retry support | Failed jobs can be retried independently |

### Recommended Libraries

| Library | Use Case | Pros | Cons |
|---------|----------|------|------|
| **Action Scheduler** (`woocommerce/action-scheduler`) | Full-featured async processing | DB-backed, WP-Cron + dedicated worker support, progress UI, retry logic, batch size control | Heavier dependency; requires its own database tables |
| **WP Background Processing** (`deliciousbrains/wp-background-processing`) | Lightweight background jobs | Minimal footprint, no DB schema, simple API | No persistent queue, no built-in retry, no progress tracking |

### Non-Blocking Execution Pattern

Both libraries work by spawning separate HTTP requests or CLI processes:

```
┌──────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  User Request │────▶│ Enqueue Jobs     │────▶│ Response Sent   │
│  (page load)  │     │ (milliseconds)   │     │ (instant)       │
└──────────────┘     └──────────────────┘     └─────────────────┘
                                                    │
                          ┌─────────────────────────┤
                          │                         │
                    ┌─────▼──────┐           ┌──────▼─────┐
                    │ WP-Cron    │           │ Dedicated  │
                    │ (HTTP)     │           │ Worker CLI │
                    └────────────┘           └────────────┘
                          │                         │
                    ┌─────▼──────┐           ┌──────▼─────┐
                    │ Process    │           │ Process    │
                    │ Batch 1    │           │ Batch 1    │
                    │ Batch 2    │           │ Batch 2    │
                    │ ...        │           │ ...        │
                    └────────────┘           └────────────┘
```

**Key properties:**
- The user's page loads in milliseconds regardless of total work
- Each batch runs in isolation — memory is freed between batches
- Batches respect PHP `max_execution_time` — configurable per queue
- Simultaneous disk thrashing is avoided by processing one batch at a time

### Reference

- Action Scheduler: `https://actionscheduler.org/`
- WP Background Processing: `https://github.com/deliciousbrains/wp-background-processing`
- WordPress Plugin Handbook: `https://developer.wordpress.org/plugins/cron/`

---

## TD-16: N+1 HTTP Requests in Patch Velocity / Canary / Soak Checks

**Severity:** 🔴 Critical | **Category:** Cat 22 — Performance / N+1 HTTP | **Chain:** `chain-amplifier`

### Description

For each classified CVE, the premium patching flow makes up to three sequential outbound HTTP requests — one each for patch age (`soak-timer.php`), stability gate (`stability-gate.php`), and canary group (`canary.php`). There is no batching or caching between them. With 20 CVEs this produces ~60 HTTP requests during a single cron run, each with its own DNS lookup, TLS handshake, and timeout risk.

### Affected Code

| File | Lines | Call |
|------|-------|------|
| `premium/soak-timer.php` | 22–23 | `wp_remote_get( WPIDS_PREMIUM_API_URL . '/patch-age/' ... )` |
| `premium/stability-gate.php` | 18–19 | `wp_remote_get( WPIDS_PREMIUM_API_URL . '/stability/' ... )` |
| `premium/canary.php` | 29–30 | `wp_remote_get( WPIDS_PREMIUM_API_URL . '/canary/' ... )` |

### Recommended Fix

1. Replace per-patch lookups with a single batch endpoint on the premium API that accepts `patch_ids[]` and returns all statuses in one response.
2. If the premium API cannot be changed, cache results in a single transient keyed by channel + patch list, with a short TTL (e.g. 5 minutes).
3. Lazily evaluate the gates: only call canary/soak/stability for patches that have already passed earlier gates.

---

## TD-17: N+1 OSV Detail Requests

**Severity:** 🟠 High | **Category:** Cat 22 — Performance / N+1 HTTP | **Chain:** `chain-amplifier`

### Description

After receiving the batch query response from `api.osv.dev/v1/querybatch`, `cve-client.php:147-159` fetches individual CVE detail pages with a separate `wp_remote_get()` call for every unique CVE ID. The batch endpoint already returns vuln summaries; the per-id calls duplicate work and multiply latency linearly with finding count.

### Affected Code

- `free/includes/cve-client.php:147-159` — loops over `$unique_ids`, calling `wp_remote_get( $detail_url )` for each.

### Recommended Fix

1. Stop fetching individual `/vulns/{id}` pages. Use the data returned by `querybatch`; merge `details` from the batch response if needed.
2. If extended details are required, add a transient cache keyed by CVE ID with a long TTL (24h+), so repeated scans don't re-fetch the same detail.

---

## TD-18: Triple Directory Walking

**Severity:** 🟠 High | **Category:** Cat 22 — Performance / Repeated I/O | **Chain:** `standalone`

### Description

On every scan, the plugin walks every active plugin directory four separate times with independent `RecursiveDirectoryIterator` instances:

- `manifest.php:65-86` — resolves PSR-4 source files
- `ast-scanner.php:400-426` — finds PHP files for tokenization
- `js-scanner.php:546-583` — finds JS/PHP files for library detection
- `impact-classifier.php:215-237` — finds PHP files for source-scan patterns

Each walk issues thousands of `stat()` calls and string operations. On sites with large plugins this dominates CPU time during the scan.

### Recommended Fix

1. Introduce a single directory-walking utility that returns a flat list of files by extension.
2. Share that file list across all four scanners.
3. Allow scanners to filter by extension/sub-directory in memory rather than re-iterating.

---

## TD-19: Unconditional Loading of Heavy Scanner Classes

**Severity:** 🟡 Medium | **Category:** Cat 22 — Performance / Unnecessary Work | **Chain:** `standalone`

### Description

`free/wp-insecure-dependency-scanner.php:26-36` calls `require_once` for the AST scanner, JS scanner, source scanner, impact classifier, manifest, CVE client, and admin UI on every single request — frontend and admin. None of these are needed unless the cron job runs or the admin page is loaded.

### Affected Code

- `free/wp-insecure-dependency-scanner.php:26-36` — top-level `require_once` calls
- `premium/loader.php:10-19` — same pattern for premium includes

### Recommended Fix

1. Move requires inside the functions / classes that actually use them.
2. Use Composer's autoloader instead of manual `require_once` for class files.
3. For premium: check `defined('WPIDS_PREMIUM_ACTIVE')` or load via a late `init` hook rather than unconditional `require_once`.

---

## TD-20: O(n²) Applied-Patch Membership Check

**Severity:** 🟡 Medium | **Category:** Cat 22 — Performance / Algorithmic | **Chain:** `standalone`

### Description

`premium/includes/patcher.php:62` checks `in_array( $cache_key, $applied_cache, true )` inside a `foreach` over `$patches`. `$applied_cache` is a flat list of strings and grows linearly with patch history. This turns patch deduplication into O(n²).

### Affected Code

- `premium/includes/patcher.php:62` — `in_array( $cache_key, $applied_cache, true )`
- `premium/includes/patcher.php:85-88` — subsequent append/remove on the same flat list

### Recommended Fix

- Store `$applied_cache` as a hash map (`[$plugin_slug . ':' . $patch_id => true]`) so membership checks and updates are O(1). Serialize/flatten only when persisting to the option.

---

## TD-21: Repeated `get_option()` Calls for Large Datasets

**Severity:** 🟡 Medium | **Category:** Cat 22 — Performance / Redundant I/O | **Chain:** `standalone`

### Description

`admin/ui.php` calls `get_option()` for `wpids_available_patches`, `wpids_source_findings`, `wpids_js_findings`, `wpids_ast_findings`, and `wpids_scan_log` in `render_page()`, `render_plugin_vulnerabilities()`, `render_business_impact_view()`, and `render_scan_log()`. Each call deserializes the full option from the database. For `wpids_scan_log` this includes multiple raw request/response bodies.

### Affected Code

- `free/admin/ui.php:429-461` — `render_page()` loads all options
- `free/admin/ui.php:617-643` — `render_plugin_vulnerabilities()` loads them again
- `free/admin/ui.php:234-248` — `render_business_impact_view()` loads them again
- `free/admin/ui.php:882` — `render_scan_log()` loads them again

### Recommended Fix

1. Load all options once at the top of `render_page()` and pass them to sub-renderers.
2. Split `wpids_scan_log` from the heavy raw-response data — store raw payloads in a separate transient or file to avoid bloating the main option.

---

## TD-22: Option Thrashing in Rollback Store

**Severity:** 🟡 Medium | **Category:** Cat 22 — Performance / Redundant I/O | **Chain:** `standalone`

### Description

`premium/includes/rollback.php:24` calls `update_option( self::STORE_KEY, $store )` inside `store_pre_patch()` for every single file that is patched. Each call rewrites the entire option value (potentially megabytes of base64-encoded file content). With 50 patched files this issues 50 full option writes in one request.

### Affected Code

- `premium/includes/rollback.php:10-25` — `store_pre_patch()`
- `premium/includes/rollback.php:28-46` — `store_package_archive()` (same pattern)

### Recommended Fix

1. Buffer rollback records in memory and call `update_option()` once at the end of the patching run.
2. For package archives, write to a transient or file storage rather than a fat option row.

---

## TD-23: Manifest Re-Reads Per Scan

**Severity:** 🟡 Medium | **Category:** Cat 22 — Performance / Redundant I/O | **Chain:** `standalone`

### Description

`WPIDS_Manifest::get_packages()` is invoked independently in:
- `wpids_do_discovery()` (`free/wp-insecure-dependency-scanner.php:113`)
- `WPIDS_Patcher::run()` (`premium/includes/patcher.php:38`)
- `wpids_premium_do_patch_check()` (`premium/loader.php:38`)

Each call re-reads `installed.json` from every active plugin directory and reparses JSON. The file contents do not change during a single scan.

### Recommended Fix

- Cache the manifest result in a static variable or transient for the duration of the request. Invalidate the cache only on hook invocations where a patch has actually modified vendor files.

---

## TD-24: Huge Option Payloads Slow Down All Reads

**Severity:** 🟡 Medium | **Category:** Cat 22 — Performance / Data Bloat | **Chain:** `standalone`

### Description

`wpids_scan_log` is capped at 10 entries (`free/wp-insecure-dependency-scanner.php:379`), but each entry stores full raw request bodies, per-file findings, and classification detail strings. Over time the options table row grows large enough to noticeably slow every `get_option()` call, including calls by unrelated plugins using autoloaded options.

### Recommended Fix

1. Store per-run detail in a dedicated custom table or as a file in `wp-content/uploads/`.
2. Keep only the summary (counts, top risks, last-run timestamp) in the options table.
3. Consider an automatic expiry older than 10 runs, or move the 10-entry buffer to a transient with a 24h TTL.

---

## TD-25: AST Scanner Tokenization Overhead

**Severity:** 🟡 Medium | **Category:** Cat 22 — Performance / CPU | **Chain:** `standalone`

### Description

`ast-scanner.php:90-175` tokenizes every PHP file with `token_get_all()` then manually walks the token array to extract function boundaries. The brace-matching loop has a hard cap of 50k tokens (`ast-scanner.php:139`), which silently truncates large files. On a plugin with many large files this step dominates CPU usage.

### Recommended Fix

1. Skip vendor files at the `find_php_files` level rather than filtering after discovery.
2. Replace the manual brace-matching loop with `token_get_all()`'s native block scoping or a dedicated parser library.
3. Cache token/finding results with a hash of file content + plugin version so unchanged files aren't re-tokenized on every scan.
