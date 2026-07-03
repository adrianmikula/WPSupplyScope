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
