---
# 5. Diff-Based Patch Deployment & Lifecycle
> **MVP Priority:** Core  
> **Depends on:** #2, #3  
>  
> Unified diff format, trial/stable/unstable lifecycle, stability gating, and free vs premium patch channels. Quality and distribution layer over the raw patches.
---


## Current Implementation State (2026-06-27)

| Planned component | Current status |
|---|---|
| `patch-create-diff.php` (renamed from `patch-draft.php`) | ❌ Not started. `patch-draft.php` still exists and produces whole-file `type: "replace"` entries, not unified diffs. |
| Unified diff storage (`type: "patch"`, `diff: "..."`) | ❌ Not started. Current format: `type: "replace"` with base64 `content`. |
| Security-only diff extraction (LLM step 5) | ❌ Not started. LLM prompt in `patch-draft.php` returns full file content, not minimal diffs. |
| `diff_verification_hash` column | ❌ Not started. Schema lacks this column. |
| Trial/Stable/Unstable lifecycle views | ❌ Not started. No Edge Functions or cron jobs for promotion/demotion. |
| `patch_trials`, `patch_plugin_versions`, `patch_plugin_failures` tables | ❌ Not started |
| `patch_plugin_stability` view | ❌ Not started |
| `eligible_free_patches` / `eligible_trial_patches` / `eligible_stable_patches` views | ❌ Not started |
| Per-site probe list discovery | ❌ Not started |
| `php -l` pre/post check | ❌ Not started |
| `trial-metrics.php`, `patch-withdraw.php`, etc. | ❌ Not started |

**The end-to-end patch pipeline has been partially verified for the upgrade-first path only.**

## Goals

- Produce **minimal, non-breaking, non-destructive** patches that touch only the code changes necessary to close a specific CVE
- Deploy via a staged lifecycle (`draft → trial → stable → unstable → withdrawn`) with automatic stability gating
- Support both the **upgrade-first** path (composer update to patched version) and an **LLM-generated diff fallback** when no compatible fixed version exists
- Capture per-patch, per-plugin, per-plugin-version stability data so patch quality can be tracked granularly
- Avoid full QA cycles by using **runtime health signals from live sites** as the primary quality gate

## Core Principles

1. **Minimal diff scope**: A patch must contain only the security-relevant changes required to close the CVE. Unrelated refactoring, formatting, or API changes from upstream are stripped.
2. **Upgrade-first, patch-fallback**: If `patched_version` exists and is demonstrably compatible, prefer an upgrade. File patches are the fallback.
3. **Runtime is the test suite**: No local QA environment is required. The collective outcomes from trial deployments are the validation signal.
4. **Never break the site**: The health check must run after every patch application. Failure triggers immediate rollback.
5. **Free users act as trial testers; premium users get stability guarantees**: Free-tier sites receive patches in `trial` status and their outcomes generate the stability data. Premium users receive only `stable` patches. The premium value proposition shifts from "early access" to "reliability — patches validated at scale before you see them."

---

## Patch Format: Diff, Not Whole File

Replace the current `type: replace` whole-file format with a unified diff format.

### Why diffs

- **Reviewable**: A 5-line diff is auditable by a human. A 500-line whole-file replacement is not.
- **Scope-preserving**: The diff format forces the patch to only contain changes. Unchanged code is not sent, reducing the risk of reformatting noise or accidental API-breaking restructures.
- **Re-apply resilience**: After a plugin update, it's possible to detect whether a diff still applies cleanly and re-prompt the LLM if needed.
- **Rollback-compatible**: The rollback system stores the original file content; applying a diff is reversible since `patch -R` inverts the operations.

### File schema

```json
{
  "path": "src/Client.php",
  "type": "patch",
  "diff": "@@ -27,7 +27,7 @@\n-    $allowed_redirect_domains = [];\n+    $allowed_redirect_domains = array_filter($urls);",
  "expected_hash": "sha256:abc123...",
  "source_version": "1.1.4"
}
```

Fields:
- `path`: relative path within the plugin directory
- `type`: `"patch"` (unified diff) or `"replace"` (whole file, only for non-PHP assets)
- `diff`: unified diff string (as produced by `diff -u`)
- `expected_hash`: SHA-256 of the file content after the patch is applied. Verified at runtime.
- `source_version`: the version of the source the diff was generated against (for re-generation if a plugin update invalidates the diff)

---

## Extracting Security-Only Changes

### Problem

When a library releases a fixed version, the upstream commit may bundle unrelated refactoring. A naïve diff between the vulnerable and fixed versions is too broad.

### Approach

1. **Fetch the fix commit from GitHub** (or the packed tarball metadata) to identify which files changed
2. **For each changed file**, run the LLM with a scoped prompt:
   > "Here is the unified diff between the vulnerable file and the fixed file. Identify the minimum set of changes required to close CVE-XXXX-YYYY. Strip any changes related to: code formatting, comments, docblocks, variable renaming, refactoring, or non-security-related features. Return only the security-relevant hunks as a unified diff."

3. **Validate diff size**: If the LLM's output diff touches more than N% of the source file's lines, flag for human review rather than auto-publishing. A heuristic: >30% line change ratio = flag.

### Fallback (no fixed version available)

When no `patched_version` exists, the LLM receives the vulnerable file and is prompted to generate a security fix diff from scratch:
> "Here is file.php from library X version Y. CVE-YYYY-ZZZZ allows [description]. Generate a minimal diff that closes this vulnerability. Do not reformat or restructure unrelated code."

---

## Patch Lifecycle: Draft → Trial → Stable → Unstable → Withdrawn

```
  draft (patch being authored, not yet trialed)
    │
    ▼  author marks ready for trial
  trial (actively trialed on free-tier sites; premium skips trials)
    │
    ├── failure_rate ≤ threshold AND trial_applications ≥ minimum
    │       │
    │       ▼
    │   stable (ready for full production rollout)
    │
    ├── failure_rate > threshold OR new CVE discovered on same line
    │       │
    │       ▼
    │   unstable (blocked, requires human review to re-trial or withdraw)
    │
    └── explicitly withdrawn by human
            └── no longer distributed
```

### Status definitions

| Status | Who sees it | Auto-gating |
|---|---|---|
| `draft` | none | Created by pipeline or human |
| `trial` | free-tier sites only | Set manually after review |
| `stable` | all users (free + premium) | Auto-promoted when trial metrics pass |
| `unstable` | none | Auto-demoted when failure rate exceeds threshold |
| `withdrawn` | none | Set by human; also used for patches superseded by stable |

---

## Database Schema v2

### `security_patches` (patch definition, one row per CVE+library)

```sql
CREATE TABLE IF NOT EXISTS security_patches (
    patch_id               VARCHAR(128) PRIMARY KEY,
    cve_id                 VARCHAR(32)  NOT NULL,
    library_name           VARCHAR(255) NOT NULL,
    library_version        VARCHAR(64)  NOT NULL,
    patched_version        VARCHAR(64),
    affected_versions      VARCHAR(64)  NOT NULL DEFAULT '',
    severity               VARCHAR(32)  NOT NULL DEFAULT '',
    status                 VARCHAR(32)  NOT NULL DEFAULT 'draft',
    cve_description        TEXT,
    files                  JSONB,
    upgrade_priority       BOOLEAN      NOT NULL DEFAULT true,
    upgrade_failed         BOOLEAN      NOT NULL DEFAULT false,
    upgrade_failure_reason VARCHAR(64),
    diff_verification_hash VARCHAR(64),
    created_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
```

Key changes from v1:
- `patched_version` is nullable (a patch may have no upgrade path)
- `upgrade_priority` controls whether the runtime attempts upgrade before file patches
- `cve_description` provides the LLM with the vulnerability description for better diff generation
- `affected_versions` stays as a human-readable string for display; actual semver matching lives in application logic

### `patch_plugin_versions` (stable patch per plugin+version)

Maps which plugins at which installed versions can accept a given patch.

```sql
CREATE TABLE IF NOT EXISTS patch_plugin_versions (
    id                BIGSERIAL PRIMARY KEY,
    patch_id          VARCHAR(128) NOT NULL REFERENCES security_patches(patch_id),
    plugin_slug       VARCHAR(255) NOT NULL,
    plugin_version    VARCHAR(64)  NOT NULL,
    is_applicable     BOOLEAN      NOT NULL DEFAULT true,
    last_checked_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE(patch_id, plugin_slug, plugin_version)
);
```

When a patch is stable, the cloud backfill populates this table based on the bundle-manifest data from agent installs. The WordPress runtime checks this table: "is there a stable patch for my installed version of WooCommerce?"

### `patch_outcomes` (per-application telemetry)

Replaces/supersedes `security_outcomes`. Richer and scoped to one patch application attempt.

```sql
CREATE TABLE IF NOT EXISTS patch_outcomes (
    id                  BIGSERIAL PRIMARY KEY,
    patch_id            VARCHAR(128) NOT NULL REFERENCES security_patches(patch_id),
    plugin_slug         VARCHAR(255) NOT NULL,
    plugin_version      VARCHAR(64),
    wp_version          VARCHAR(16),
    php_version         VARCHAR(16),
    site_env_hash       VARCHAR(64),
    outcome             VARCHAR(32)  NOT NULL,
    -- outcome values: applied, rolled_back, failed, zip_restored, manually_rolled_back
    failure_reason      VARCHAR(64),
    -- failure_reason values: health_check_fail, upgrade_conflict, unsupported_source, patch_apply_fail
    php_error           TEXT,
    http_check_ms       INTEGER,
    was_trial           BOOLEAN      NOT NULL DEFAULT false,
    applied_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_outcomes_patch ON public.patch_outcomes (patch_id, applied_at);
CREATE INDEX idx_outcomes_site ON public.patch_outcomes (site_env_hash, applied_at);
```

### `patch_trials` (trial campaign metadata)

```sql
CREATE TABLE IF NOT EXISTS patch_trials (
    patch_id            VARCHAR(128) PRIMARY KEY REFERENCES security_patches(patch_id),
    trial_started_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    trial_applications  INTEGER      NOT NULL DEFAULT 0,
    trial_failures      INTEGER      NOT NULL DEFAULT 0,
    trial_conversion_pct INTEGER     NOT NULL DEFAULT 100,
    -- percentage of free-tier sites receiving this trial patch (100% = all non-premium sites)
    min_applications   INTEGER      NOT NULL DEFAULT 200,
    failure_threshold  NUMERIC(4,2) NOT NULL DEFAULT 0.02,
    -- auto-promote if failure_rate ≤ 2%
    auto_promote        BOOLEAN      NOT NULL DEFAULT true,
    evaluated_at        TIMESTAMPTZ
);

Fields:
- `trial_conversion_pct`: percentage of free-tier (non-premium) sites that receive this trial patch (default 100% — all free users are testers)
- `min_applications`: minimum data points before auto-gating triggers
- `failure_threshold`: failure rate ceiling; exceeding this auto-demotes to `unstable`

### `patch_plugin_failures` (failure rate per patch per plugin version per WP version)

For granular stability tracking when a patch works on one plugin+WP version combination but not another.

```sql
CREATE TABLE IF NOT EXISTS patch_plugin_failures (
    id              BIGSERIAL PRIMARY KEY,
    patch_id        VARCHAR(128) NOT NULL REFERENCES security_patches(patch_id),
    plugin_slug     VARCHAR(255) NOT NULL,
    plugin_version  VARCHAR(64)  NOT NULL,
    wp_version      VARCHAR(16)  NOT NULL,
    attempts        INTEGER      NOT NULL DEFAULT 0,
    failures        INTEGER      NOT NULL DEFAULT 0,
    last_attempt_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE(patch_id, plugin_slug, plugin_version, wp_version)
);
```

---

## Aggregation Views

### `patch_stability` (per-patch aggregate stability)

```sql
CREATE OR REPLACE VIEW patch_stability
WITH (security_invoker = on)
AS SELECT
    o.patch_id,
    COUNT(*) AS total_applications,
    COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'zip_restored')) AS failures,
    ROUND(
        COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'zip_restored'))::NUMERIC
        / NULLIF(COUNT(*)::NUMERIC, 0)
    , 4) AS failure_rate,
    COUNT(DISTINCT o.site_env_hash) AS unique_sites,
    MAX(o.applied_at) AS last_application
FROM public.patch_outcomes o
GROUP BY o.patch_id;
```

### `patch_plugin_stability` (per-patch per-plugin version stability)

```sql
CREATE OR REPLACE VIEW patch_plugin_stability
WITH (security_invoker = on)
AS SELECT
    o.patch_id,
    o.plugin_slug,
    o.plugin_version,
    COUNT(*) AS attempts,
    COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'zip_restored')) AS failures,
    ROUND(
        COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'zip_restored'))::NUMERIC
        / NULLIF(COUNT(*)::NUMERIC, 0)
    , 4) AS failure_rate
FROM public.patch_outcomes o
GROUP BY o.patch_id, o.plugin_slug, o.plugin_version;
```

### Patch channel views

Supabase exposes two views. Which one the site queries depends on its premium status and config.

**Free tier** — controlled entirely server-side. Free users query a single Supabase view that exposes all `stable` + `trial` patches they're eligible for. There is no patch channel concept in the free plugin code; the cloud decides what free users see by populating this view.

```sql
CREATE OR REPLACE VIEW eligible_free_patches
WITH (security_invoker = on)
AS SELECT
    ppv.plugin_slug,
    ppv.plugin_version,
    ppv.patch_id,
    sp.cve_id,
    sp.library_name,
    sp.patched_version,
    sp.files,
    sp.upgrade_priority,
    COALESCE(ps.failure_rate, 0) AS failure_rate
FROM public.patch_plugin_versions ppv
JOIN public.security_patches sp ON sp.patch_id = ppv.patch_id
LEFT JOIN public.patch_stability ps ON ps.patch_id = sp.patch_id
WHERE sp.status IN ('stable', 'trial')
  AND ppv.is_applicable = true;
```

**Premium tier** — two views, selected by the site's `patch_channel` config.

```sql
-- Premium trial channel (all non-premium data points are trial data, so trial + stable is correct)
CREATE OR REPLACE VIEW eligible_trial_patches
WITH (security_invoker = on)
AS SELECT
    ppv.plugin_slug,
    ppv.plugin_version,
    ppv.patch_id,
    sp.cve_id,
    sp.library_name,
    sp.patched_version,
    sp.files,
    sp.upgrade_priority,
    COALESCE(ps.failure_rate, 0) AS failure_rate
FROM public.patch_plugin_versions ppv
JOIN public.security_patches sp ON sp.patch_id = ppv.patch_id
LEFT JOIN public.patch_stability ps ON ps.patch_id = sp.patch_id
WHERE sp.status IN ('stable', 'trial')
  AND ppv.is_applicable = true;

CREATE OR REPLACE VIEW eligible_stable_patches
WITH (security_invoker = on)
AS SELECT
    ppv.plugin_slug,
    ppv.plugin_version,
    ppv.patch_id,
    sp.cve_id,
    sp.library_name,
    sp.patched_version,
    sp.files,
    sp.upgrade_priority,
    COALESCE(ps.failure_rate, 0) AS failure_rate
FROM public.patch_plugin_versions ppv
JOIN public.security_patches sp ON sp.patch_id = ppv.patch_id
LEFT JOIN public.patch_stability ps ON ps.patch_id = sp.patch_id
WHERE sp.status = 'stable'
  AND ppv.is_applicable = true;
```

The premium `patch_channel` setting is a site-local option:
- `'stable'` (default) → query `eligible_stable_patches`
- `'trial'` → query `eligible_trial_patches`

Premium trial users also see `stable` patches (via UNION with the trial view) so they receive patches that have already graduated while they're testing new ones.

The dirty-word concern is fully avoided: the free plugin code has no channel concept at all. The only place channel logic lives is on the premium side, and only premium sites send a `patch_channel` value to the cloud. The cloud adjusts which rows are visible in `eligible_free_patches` vs `eligible_trial_patches`/`eligible_stable_patches` independently.

Free-tier view (`eligible_free_patches`) is controlled by the cloud — you can add or remove patches from it at any time without shipping a plugin update. This is where you can run experiments: push a patch to 20% of free users via SQL, collect metrics, then release fully.

---

## Health Check: Beyond Homepage HTTP

### Requirements

The health check must verify that **non-trivial pages** still work after patching, not just the homepage. Trivial pages are static content pages (blog posts, about pages). Non-trivial pages are those that exercise forms, payments, cart flows, galleries, sliders, or API integrations.

### Implementation

1. **Sitemap discovery**: On plugin install, crawl `wp sitemap` (or fallback to parsing menu items / WooCommerce/WPForm/etc. known page types) to discover non-trivial page IDs
2. **Probe list**: Store a per-site probe list (up to ~10 pages) in `wpids_health_probes`
3. **Post-patch verification**: After applying a patch, HTTP-GET each probe page and verify:
   - HTTP 2xx/3xx (or cached 304)
   - Response body contains expected markers (form submit button HTML, cart total, gallery shortcode output, payment gateway element)
   - Response time < 5s (detection of infinite loops or deadlocks)
4. **PHP file lint**: Before and after each file patch, run `php -l` on the patched file. Syntax errors = immediate failure.
5. **Error log check** (existing): detect new PHP warnings/errors in the last 5 minutes

### Post-Patch Probe for Vendor Files

For vendor/ library patches specifically, add a **targeted function probe**:

After patching `vendor/guzzlehttp/guzzle/src/Client.php`, the probe makes an HTTP request through WordPress's HTTP API (which uses Guzzle under the hood in many setups). If the request succeeds, the patched library is functional. This is a "canary" test specific to the patched class.

For patch authors: document the recommended probe in the patch metadata. The runtime probes are best-effort; a patch without a probe still falls back to the generic health check.

---

## Patch Authorship: Extracting the Security Diff

### Pipeline

```
CVE discovered
    │
    ▼
1. Fetch patched_version from advisory (Packagist/OSV.dev)
    │
    ├── patched_version exists → UPGRADE PATH
    │       files = NULL
    │       stop
    │
    └── no patched_version → LLM PATH
            │
            ▼
        2. Fetch vulnerable source tarball from Packagist
            (library_version from site manifest)
            │
            ▼
        3. Fetch fixed source tarball from Packagist
            (patched_version from advisory; best available)
            │
            ▼
        4. Compute unified diff between vulnerable and fixed
            for each security-relevant file only
            │
            ▼
        5. LLM: security-only diff extraction
            Prompt: "Here is the full diff between the vulnerable and
            patched versions of [file]. Isolate only the hunks that are
            security-relevant for CVE-YYYY-ZZZZ. Strip refactoring,
            formatting, and non-security changes. Return a clean unified
            diff."
            │
            ▼
        6. Validate: diff line count / source line count ≤ 30%,
            else flag as needs_review
            │
            ▼
        7. LLM (fallback, only if step 5 fails or no fixed version):
            Prompt with vulnerable file and CVE description.
            Generate minimal diff closing the vulnerability from scratch.
            │
            ▼
        8. Store as draft with files[{type:'patch', diff, expected_hash}]
```

### prompt engineering guardrails

- Temperature = 0.0 (deterministic, exact)
- Output format constrained: "Return ONLY a unified diff. No commentary, no markdown, no explanation."
- System prompt: "You are a security patch diff generator. Your output is deployed to production WordPress sites. Minimality is more important than completeness."

---

## Runtime Flow: Applying a Patch

```
site runs hourly cron / manual apply
    │
    ▼
1. Determine tier and channel
    │
    ├── free tier
    │       ▼  query `eligible_free_patches` (stable + trial, cloud-controlled visibility)
    │
    └── premium tier
            │  read local config: wpids_patch_channel
            │  default: 'stable'
            │
            ├── 'stable' → query `eligible_stable_patches`
            │
            └── 'trial'  → query `eligible_trial_patches` (stable + trial)
    │
    ▼ (both tiers continue from here)
2. Filter results to (plugin_slug, plugin_version, wp_version) for installed packages
    │
    ▼
3. For each eligible patch:
    │
    ├── upgrade_priority && patched_version set
    │       │
    │       ▼  run_composer_update(package, patched_version)
    │           │
    │           ├── exit 0 → health_check()
    │           │       ├── PASS → report outcome 'applied' (upgrade)
    │           │       └── FAIL → rollback, log failure_reason='upgrade_conflict'
    │           │               if files exist → fall through to file patch path
    │           │               else → mark upgrade_failed=true, stop
    │           │
    │           └── exit non-zero → log failure_reason='upgrade_conflict'
    │                   if files exist → fall through to file patch path
    │                   else → mark upgrade_failed=true, stop
    │
    └── file patch path (upgrade skip, no upgrade_priority, or upgrade failed)
            │
            ▼  for each file in patch.files:
                │
                ├── lint check (php -l target_path)
                │   FAIL → abort entire patch, rollback all applied so far
                │
                ├── store pre-patch content in rollback store
                │
                ├── apply diff (patch -p1 --dry-run first; if clean, apply)
                │   FAIL → log 'patch_apply_fail', skip file
                │
                └── verify expected_hash matches resulting file
                    MISMATCH → rollback, log 'hash_mismatch'
            │
            ▼  health_check() (probe pages + error log)
                │
                ├── PASS → report outcome 'applied'
                │
                └── FAIL → rollback all files in patch
                          log failure_reason='health_check_fail'
```

Free-tier sites always see both `stable` and `trial` patches via a single view. The cloud controls what free users receive by populating `eligible_free_patches` — no plugin-side bending is needed. Premium sites choose their channel locally (`wpids_patch_channel`), defaulting to `'stable'`. Trial-channel premium sites also receive stable patches (via UNION with their trial result set) so they don't miss promotions from trial → stable.

---

## Premium vs Free Patch Access

| Tier | Patch Channel Config | What They Receive | Rollback Console | Stability Guarantee |
|---|---|---|---|---|
| Free | No config (cloud-controlled) | All patches in `eligible_free_patches` (stable + trial, adjusted by cloud) | Basic (last 30 days) | None |
| Premium | `wpids_patch_channel` — `'stable'` (default) or `'trial'` | `'stable'`: only `stable` patches. `'trial'`: `stable` + `trial` patches. | Full history | Backstop SLA on stable patches |

Free users have no `patch_channel` setting in the plugin. The Supabase view `eligible_free_patches` is the single point of control for what free-tier sites receive. A patch can be added or removed from that view at any time from the cloud without shipping a plugin update.

Premium users see a `Patch Channel` setting (stable or trial). Default is `'stable'`. This setting is a premium-only option. It is never exposed to free-tier code paths. The premium cron reads `get_option('wpids_patch_channel', 'stable')` and selects the corresponding Supabase view.

---

## Vendor File Patch Limitation (Tech Debt)

Documented in `docs/techdebt/vendor_patch_persistence.md`:

- Patches to `vendor/` directories inside plugins are overwritten when the parent plugin updates
- Current behavior: the hourly cron re-applies patches, but there is a window between the plugin update and the next cron run where the site is unpatched
- Detection: add a `wpids_patch_staleness_check` hook that runs on `upgrader_process_complete` and immediately re-evaluates patches after any plugin update
- Future improvement: instead of patching the vendor file in-place, inject a WordPress MU-plugin that uses Composer's vendor-dir override or autoloader hooks to route the vulnerable class through a patched copy. This survives plugin updates.

---

## Post-Patch Probes: Targeted Verification

For patches to plugin PHP files (not vendor), the LLM authorship step includes a probe specification:

```json
{
  "probe": {
    "type": "wp_remote_get",
    "path": "/wp-admin/admin-ajax.php",
    "action": "wpids_probe_patched_function",
    "arguments": { "proof": "expected_value_after_fix" },
    "expect_response_contains": "expected_response_marker"
  }
}
```

At runtime, after applying the patch:
1. Fire the probe request
2. Assert the response matches expectations
3. If it doesn't, rollback immediately and log the specific failure reason

This is more useful than the generic homepage check because it validates the actual patched code path.

---

## CLI Tooling Plan

Scripts to support the new lifecycle:

| Script | Purpose |
|---|---|
| `patch-create-diff.php` | Takes a CVE + library; fetches tarballs; produces security-only diff draft (replaces `patch-draft.php`) |
| `patch-trial.php` | Moves a draft patch to trial status; all free-tier sites receive it; starts the clock on metrics collection |
| `patch-promote.php` | Evaluates `patch_trials` against `patch_stability`; promotes to stable or demotes to unstable |
| `patch-withdraw.php` | Marks a patch withdrawn; used when a patch is superseded or found unsafe |
| `patch-status.php` | Shows per-patch per-plugin per-WP-version stability breakdown for CLI monitoring |
| `trial-metrics.php` | Generates a summary of trial applications, failures, and promotion readiness |

---

## Implementation Sequence

### Phase 0: Schema Migration
- Add `upgrade_priority`, `cve_description`, `diff_verification_hash` to `security_patches`
- Create `patch_trials`, `patch_plugin_versions`, `patch_plugin_failures`, `patch_outcomes`
- Create stability aggregation views
- Migration SQL in `sql/migrations/002_patch_lifecycle.sql`

### Phase 1: Diff-Based Patch Authoring
- Rewrite `scripts/patch-draft.php` → `scripts/patch-create-diff.php`
- Implement security-only diff extraction prompt in `scripts/lib/openrouter.php`
- Add diff validation (line ratio ≤ 30%, else flag)
- Store patches with `type: "patch"` and `expected_hash`

### Phase 2: Trial / Stable / Unstable Lifecycle
- Replace `eligible_stable_patches` and `eligible_trial_patches` with three views: `eligible_free_patches` (stable + trial, cloud-controlled), `eligible_stable_patches` (stable only), `eligible_trial_patches` (stable + trial)
- Free-tier plugin code always queries `eligible_free_patches`; no channel logic, no config
- Premium plugin code adds `wpids_patch_channel` option (`'stable'` default, or `'trial'`) and selects the appropriate view
- Add `trial` and `unstable` to the `status` enum checks throughout runtime
- Implement `patch-trial.php` and `patch-promote.php`
- Modify `stability-gate.php` to consult `patch_stability` view with per-patch thresholds

### Phase 3: Enhanced Health Check
- Implement per-site probe list discovery (`wpids_health_probes` option)
- Add `php -l` pre/post check in `apply_single_patch()`
- Add targeted post-patch probes from patch metadata

### Phase 4: Per-Plugin-Per-WP-Version Stability Tracking
- `patch_plugin_versions` population from cloud backfill
- `patch_plugin_failures` updated on each runtime outcome (includes `wp_version`)
- `patch_plugin_stability` view used in `eligible_stable_patches`

### Phase 5: Free-Tier Trial Model + Premium Channel Config
- Free plugin code has no patch channel setting and always queries `eligible_free_patches`; cloud controls visibility entirely via that view
- Premium plugin code gains `wpids_patch_channel` option (`'stable'` default, `'trial'` opt-in); selects `eligible_stable_patches` or `eligible_trial_patches`
- Premium trial users receive both `stable` and `trial` patches (trial view includes stable), preventing missed promotions
- Telemetry tags each outcome with `was_trial` so the stability view can separate trial metrics from stable
- Cloud can adjust free-tier visibility by modifying rows in `eligible_free_patches` without a plugin update
