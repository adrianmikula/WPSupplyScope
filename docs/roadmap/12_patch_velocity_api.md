---
# Phase 12: Patch Velocity API Service
> **MVP Priority:** Medium
> **Depends on:** Phase 1 (cloud backend as optional), Phase 0b (AST scanning)
> **References:** 
> - `docs/marketing/three_layer_detection_stack.md` (Layer 1 context)
> - `docs/marketing/zero_day_collapse_and_predictive_simulation.md` (positioning shift from reactive to predictive)
> - `docs/marketing/unique_differentiation.md` (competitive moat)
> - `docs/investigations/patch-velocity-no-data.md` (data-source research)
---

## Status: **Proposed — Not Started**

## Motivation

The current patch velocity calculator (`free/includes/patch-velocity.php`) is mathematically sound but **data-starved at the eligibility gate**. Every existing public vulnerability database fails to supply both fields the gate requires:

| Source | `cve_published` | `fixed_version` | Patch release date | Auth required |
|--------|:-:|:-:|:--:|:-:|
| OSV.dev Packagist | ❌ (OSV date, not CVE date) | ✅ | ❌ | No |
| WPScan API | ✅ | ✅ | ❌ | Token + 25/day |
| Wordfence feed | ✅ | ✅ | ❌ | No (117MB download) |
| NVD API | ✅ | ❌ | ❌ | No |
| WordPress.org API | ❌ | ❌ | ✅ (Last-Modified) | No |

The patch velocity score answers a specific WordPress-domain question: **"How quickly does the author of this plugin respond to published vulnerabilities that affect their plugin?"** This is not a Composer-dependency question — it is a measure of *WordPress maintainer responsiveness*, and no existing public API provides this dataset cleanly.

The current plugin client attempts live calculation per-install, but the upstream CVE data sources do not reliably return both `published` and `fixed` for WordPress plugins, so `eligible` is always zero in practice.

## Strategic Context

The `zero_day_collapse_and_predictive_simulation.md` document identifies a structural inversion: as time-to-exploit collapses toward zero, *reactive* CVE scanning becomes a compliance checkbox rather than a purchase driver. Patch velocity measurement is the natural complement — it answers not *"is this plugin vulnerable?"* but *"how fast does this vendor respond when they are?"*

This reframes the product from "one more CVE checker" to **"the only WordPress security tool that measures ecosystem responsiveness."**

From `unique_differentiation.md`:

> The defensible ground is the *combination* of structural WordPress-ecosystem knowledge with patch-pipeline safety rigor and portfolio-level correlation.

A curated, no-auth Patch Velocity API is that structural knowledge — compiled once, served to every install.

## Proposed Solution

Build and publish a standalone **WPIDS Patch Velocity API** (`api.wpids.org`) that:

1. Harvests CVE disclosures for WordPress plugins from multiple sources
2. Matches each CVE to the WordPress.org plugin slug and fixed version
3. Resolves the actual patch release timestamp via `downloads.wordpress.org` Last-Modified headers
4. Publishes a clean, rate-limited, no-auth REST endpoint:

```
GET https://api.wpids.org/v1/velocity/{slug}
GET https://api.wpids.org/v1/velocity/{slug}/history
GET https://api.wpids.org/v1/leaderboard?metric=fastest|slowest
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

## Architecture

### Data Collection (cron, low frequency)

Nightly job (GitHub Action or Supabase Edge Function):

1. Poll WPScan recent disclosures API (or WPVulnerability API) for new plugin CVEs
2. For each CVE, extract: `cve_id`, `plugin_slug`, `published` date, `fixed_in` version
3. HEAD `downloads.wordpress.org/plugin/{slug}.{fixed_in}.zip` → parse `Last-Modified`
4. Compute `velocity_hours = patched_at - published`
5. Store in Postgres table:

```sql
CREATE TABLE patch_velocity (
  cve_id         TEXT PRIMARY KEY,
  slug           TEXT NOT NULL,
  published_at   TIMESTAMPTZ NOT NULL,
  fixed_in       TEXT NOT NULL,
  patched_at     TIMESTAMPTZ NOT NULL,
  velocity_hours NUMERIC NOT NULL,
  badge          TEXT NOT NULL,  -- green/yellow/red
  source         TEXT,           -- 'wpscan' | 'wordfence' | 'nvd'
  created_at     TIMESTAMPTZ DEFAULT NOW()
);
```

### API Layer

Cloudflare Workers or Supabase Edge Function:

- `GET /v1/velocity/{slug}` — latest aggregate + badge
- `GET /v1/velocity/{slug}/history` — per-CVE breakdown
- `GET /v1/leaderboard?metric=fastest|slowest&limit=20` — optional engagement feature
- Cache: `Cache-Control: public, max-age=86400`
- Rate-limit: 100 req/min per IP (generous for plugin scan usage)
- No auth required for read-only endpoints

### WPIDS Plugin Integration

```php
// In free/wp-insecure-dependency-scanner.php patch-velocity section:
$api_url = "https://api.wpids.org/v1/velocity/{$slug}";
$response = wp_remote_get( $api_url, [ 'timeout' => 3 ] );

if ( ! is_wp_error( $response ) && wp_remote_retrieve_response_code( $response ) === 200 ) {
    $data = json_decode( wp_remote_retrieve_body( $response ), true );
    // Use API data directly
} else {
    // Fallback: existing live-calculation path (eventual)
}
```

## Why Build This

1. **No existing source provides this exact dataset** in a clean, consumable form
2. **WPIDS already scans every WordPress site** — anonymous aggregate telemetry can validate and enrich the dataset
3. **First-mover advantage**: "WordPress Patch Velocity" is not yet a defined category
4. **No-auth, no-key for end users**: the plugin just works; the API service absorbs the ingestion complexity
5. **Marketing positioning** (from `zero_day_collapse_and_predictive_simulation.md`):
   > "We don't just detect vulnerabilities — we measure how fast the WordPress ecosystem fixes them."

## Implementation Order

1. **Data collection pipeline** (1–2 weeks)
   - Script to fetch recent CVEs from WPScan / WPVulnerability
   - WordPress.org download header resolver
   - Postgres schema + nightly cron

2. **API layer** (1 week)
   - Cloudflare Worker or Supabase Edge Function
   - Cache + rate-limit headers
   - Deploy to `api.wpids.org`

3. **WPIDS client integration** (1 week)
   - Replace/ supplement current live-calculation path
   - Graceful fallback if API unreachable

4. **Public launch + marketing** (ongoing)
   - Announce API with blog post + dataset preview
   - Security researchers cite API in CVE write-ups → backlinks and authority
   - Enterprise customers: "Your plugins average 3.2 days to patch vs. ecosystem median of 5.1 days"

## Scope Boundaries

- **Phase 12 covers:** Velocity API for official WordPress.org plugins only
- **Deferred to later phase:** Premium plugin slugs (no public download headers), theme velocity, fleet-wide aggregation dashboards
- **Not a goal:** Replace the existing live-calculation fallback — keep it as backup

## Marketing Angles

> **"Powered by the WPIDS Patch Velocity API — the industry standard for WordPress maintainer responsiveness."**

From `three_layer_detection_stack.md`:
> Layer 1 moves from primary value to compliance checkbox. "We also check known CVEs because auditors expect it" — not "this is how we keep you safe."

Patch velocity is the Layer 1.5 that turns "compliance checkbox" into **competitive intelligence**. It is the natural bridge between reactive CVE detection and the predictive simulation layer described in `zero_day_collapse_and_predictive_simulation.md`.

## Success Criteria

- API returns velocity data for ≥ 80% of queried plugin slugs
- 99th-percentile API latency < 200ms (Cloudflare edge)
- WPIDS plugin scan shows colored badge for ≥ 50% of plugins (up from 0% today)
- No API auth required by end users
- No bundled API keys in the plugin distribution

## Extension: WPIDS Browser Badge (wordpress.org overlay)

A lightweight browser extension or userscript that calls the same Phase 12 API
and overlays security scores directly on **wordpress.org plugin pages** as users
browse the marketplace. This makes the velocity data visible at the moment of
plugin discovery — not just after installation.

### What it renders

On `https://wordpress.org/plugins/{slug}/`, inject a small badge next to the
plugin name and in the sidebar:

```
┌─────────────────────────────┐
│ WPIDS Security Score         │
│ Patch Velocity: 🟡 2.3 days │
│ CVE Coverage:   🟢 Known     │
│ AST Risk:       🔴 3 findings│
│ Overall Grade:  C+           │
└─────────────────────────────┘
```

The badge pulls from the same `/v1/velocity/{slug}` endpoint and supplements it
with the scanner's AST taint-analysis findings (Phase 0b) and known CVE list.

### Why this matters

- **Marketplace moment:** Most plugin decisions happen on wordpress.org before
  install. A badge there influences install behavior at the point of choice.
- **Earned media:** Security journalists and podcasters will screenshot and share
  badges for plugins with red ratings — free distribution for the API.
- **Vendor pressure:** Plugin authors optimize for the badge. A yellow/red badge
  on your plugin page is a direct revenue signal. This is the same mechanic that
  made SSL Labs/SSLLabs a driver for HTTPS adoption.
- **Zero friction for users:** No WordPress install required. The extension works
  for anyone browsing wordpress.org, including people who have never heard of WPIDS.

### Implementation

- **Userscript first** (Tampermonkey/Greasemonkey) — single `.user.js` file, no
  Chrome Web Store / Firefox Add-ons approval process. Distribute via GitHub Releases.
- **Browser extension later** (Chrome/Firefox) for auto-updates and broader reach.
- **CORS:** wordpress.org does not restrict cross-origin API calls, so the
  userscript can call `api.wpids.org` directly from any context.

```javascript
// ==UserScript==
// @name         WPIDS Plugin Security Badge
// @namespace    https://wpids.org
// @match        https://wordpress.org/plugins/*
// @grant        GM_xmlhttpRequest
// @version      0.1.0
// ==/UserScript==

(function() {
    'use strict';
    const slug = window.location.pathname.split('/')[2];
    const api = `https://api.wpids.org/v1/velocity/${slug}`;

    const xhr = new XMLHttpRequest();
    xhr.open('GET', api, true);
    xhr.onload = function() {
        if (xhr.status === 200) {
            const data = JSON.parse(xhr.responseText);
            renderBadge(data);
        }
    };
    xhr.send();
})();
```

### Marketing angle

> **"See the WPIDS badge before you install."**

The badge on wordpress.org is the top-of-funnel acquisition channel. It turns
the Phase 12 API from a back-end service into a **visible brand presence** on the
largest WordPress plugin discovery surface on the internet.
