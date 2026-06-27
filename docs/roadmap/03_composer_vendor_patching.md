---
# 4. Composer Vendor Patching Strategy
> **MVP Priority:** Core  
> **Depends on:** #2, #3  
>  
> Remediation strategy, schema extensions, runtime rollback, and patch-applied registry. Defines *how* patches are applied to vendor directories inside plugins.
---


## Problem Statement

When a WordPress plugin is built with Composer dependencies, the `vendor/` directory is typically committed to the plugin repo (not `composer.json`/`composer.lock`). Production sites run the bundled code. If a CVE is disclosed against a bundled package, the plugin author may not ship an update promptly. The patch deployment engine must be able to apply a fix without waiting for the plugin update — but there are two qualitatively different remediation strategies:

1. **Composer upgrade** (`composer update vendor/package:version`) — replaces the entire vendor subtree.
2. **File-level patch** (diff or replace on specific PHP files inside `vendor/`) — surgical modification of the vulnerable code in-place.

The current pipeline assumes strategy 2 is always the answer. This document identifies when strategy 1 is the correct (and safer) path, and what metadata and runtime changes are required to support it.

---

## How Composer Dependencies Are Bundled in WordPress Plugins

A typical bundled Composer install inside a WordPress plugin looks like:

```
wp-content/plugins/woocommerce/
├── vendor/
│   ├── composer/
│   │   ├── installed.json          ← runtime package manifest
│   │   ├── autoload_psr4.php       ← class-to-path mapping
│   │   ├── autoload_static.php     ← static classmap (optimized)
│   │   ├── autoload_classmap.php   ← eager classmap
│   │   ├── autoload_files.php      ← required files list
│   │   ├── autoload_real.php       ← bootstrapper
│   │   └── LICENSE                 ← individual package licenses
│   ├── guzzlehttp/
│   │   └── guzzle/
│   │       ├── src/
│   │       └── ...
│   └── ...
├── vendor-bin/                     ← optional, separate tool deps
├── composer.json                   ← usually NOT committed
├── composer.lock                   ← usually NOT committed
└── woocommerce.php                  ← plugin bootstrap
```

Key characteristics:

- `vendor/` is **static, version-pinned, and committed**. There is no `composer install` step on the production site.
- `vendor/composer/installed.json` is the **runtime ground truth** for what package versions are present. The patch agent reads this via `WPIDS_Manifest::get_packages()` to discover vulnerable dependencies.
- Autoload files (`autoload_psr4.php`, `autoload_classmap.php`, `autoload_static.php`) are **generated at build time** by Composer and may contain version checksums (`743445c...`) in `autoload_static.php`.
- If a file inside `vendor/guzzlehttp/guzzle/src/` is patched, all references to that file in the autoload files remain valid — unless a class is renamed or moved.
- If the **entire vendor subtree** is replaced (upgrade path), the autoload files must be regenerated or the new ones restored.

---

## How Easy Is It to Manually Patch Each Strategy

| Strategy | Difficulty | Risk Surface | When It Works |
|---|---|---|---|
| `file:replace` whole PHP file | Easy | Breaks if classes renamed, moved, or signatures changed | Single-file vuln, stable class structure between versions |
| `file:patch` unified diff | Medium | Fragile across versions; autoload maps may invalidate | Small, surgical hunk (1–5 lines) that does not touch class structure |
| `vendor:replace_archive` | Medium | Must replace entire subtree + refresh autoload files | Any vuln where upgrade path is available and tested |
| `composer:update` | Hard | Composition conflicts, PHP version constraints, plugin autoload wire-up | Standard dep updates; requires Composer binary on site |

**The critical insight:** For a Composer-based dependency, a "patch" that just updates the vulnerable class file is **not the same as upgrading the package**. The fix may also exist in:
- A new file that didn't exist in the old version.
- A moved file (namespace or PSR-4 path change).
- An updated autoload entry.

If we only patch individual files, we are likely to **miss the full fix** or introduce inconsistencies. For WordPress plugins specifically, the safest and most complete remediation is:

> **Prefer a `vendor:replace_archive` or `composer:update` strategy whenever a fixed version (`patched_version`) is available and the diff between versions is small.**

---

## When to Prefer Upgrade vs. File Patch

```
CVE discovered for vendor/package in plugin
    │
    ▼
patched_version available in advisory?
    │
    ├── NO  → file:patch (LLM-generated diff from scratch)
    │        This is the fallback path and is inherently risky.
    │
    └── YES
            │
            ▼
        Is the package PSR-4 or classmap autoloaded?
            │
            ├── YES (most Composer packages)
            │       │
            │       ▼
            │   Are added/removed/renamed files in the diff
            │   between source and patched version?
            │       │
            │       ├── NO (diff is purely within existing files)
            │       │       → file:patch MAY be safe
            │       │
            │       └── YES
            │               → vendor:replace_archive (entire patched subtree)
            │
            └── NO (single-file or simple include)
                    → file:patch is acceptable
```

---

## Current Implementation State (2026-06-27)

| Planned schema field | Live table status | Notes |
|---|---|---|
| `remediation_type` | ❌ Missing | `patch-draft.php` updated to stop writing it; needs table migration |
| `upgrade_metadata` | ❌ Missing | No migration run yet |
| `composer_contract` | ❌ Missing | Not started |
| `affected_package_paths` | ❌ Missing | Not started |
| `upgrade_priority` | ❌ Missing | Not started |
| `upgrade_failed` | ✅ Present | Added earlier; live table has it |
| `upgrade_failure_reason` | ✅ Present | Live table has it |

`patch-draft.php:47-77` implements the vendor path using only existing columns (`upgrade_failed`, `upgrade_failure_reason`).

## Metadata Gaps: What the Current Schema Does Not Capture

The current `files[]` entry in `security_patches` stores:

```json
{
  "path": "vendor/guzzlehttp/guzzle/src/Client.php",
  "type": "patch",
  "diff": "...",
  "expected_hash": "sha256:..."
}
```

This is insufficient for Composer bundles. The schema needs:

### Per-file entry additions

| New Field | Type | Purpose |
|---|---|---|
| `package_name` | `string` | Which Composer package owns this file (e.g., `guzzlehttp/guzzle`). Allows the runtime to group files by package and decide upgrade vs. patch. |
| `package_type` | `"psr4"` / `"classmap"` / `"files"` / `"wordpress-plugin"` | Autoload type. A `classmap` change requires autoload file refreshes; a `psr4` file change usually does not. |
| `namespace` | `string?` | For PSR-4 files, the declaring namespace. Helps verify the runtime can still locate the class after patch. |
| `change_scope` | `"body"` / `"signature"` / `"structure"` | `body` = method body changed only (safe). `signature` = method signature changed (breaking risk). `structure` = class added/removed/renamed (requires archive replace). |
| `requires_autoload_refresh` | `bool` | Set true when the patch touches files listed in `autoload_classmap.php` or `autoload_static.php`. The runtime must rewrite those autoload files after applying. |

### Top-level patch additions

| New Field | Type | Purpose |
|---|---|---|
| `remediation_type` | `"file_replace"` / `"file_patch"` / `"vendor_replace_archive"` / `"composer_update"` | Disambiguates how the runtime should apply this patch. |
| `upgrade_metadata` | `object?` | Present when `remediation_type` is `vendor_replace_archive` or `composer_update`. Contains `package_name`, `old_version`, `new_version`, `dist_url`, `dist_shasum`, and a list of `replaced_paths`. |
| `composer_contract` | `object?` | When the package's autoload contract changes, describe the delta: `{"autoload_psr4_changed": true, "autoload_classmap_changed": false}`. |
| `affected_package_paths` | `string[]` | All relative paths inside `vendor/` owned by this package. The patcher uses this to know the full scope of what needs to be archived/restored on rollback. |

### Example enriched file entry

```json
{
  "path": "vendor/guzzlehttp/guzzle/src/Client.php",
  "type": "patch",
  "diff": "@@ -27,7 +27,7 @@\n-    $allowed_redirect_domains = [];\n+    $allowed_redirect_domains = array_filter($urls);",
  "expected_hash": "sha256:abc123...",
  "source_version": "7.4.2",
  "package_name": "guzzlehttp/guzzle",
  "package_type": "psr4",
  "namespace": "GuzzleHttp",
  "change_scope": "body",
  "requires_autoload_refresh": false
}
```

### Example top-level upgrade metadata

```json
{
  "remediation_type": "vendor_replace_archive",
  "upgrade_metadata": {
    "package_name": "guzzlehttp/guzzle",
    "old_version": "7.4.2",
    "new_version": "7.4.3",
    "dist_url": "https://api.github.com/repos/guzzle/guzzle/tarball/7.4.3",
    "dist_shasum": "a1b2c3d4...",
    "replaced_paths": [
      "vendor/guzzlehttp/guzzle/src/Client.php",
      "vendor/guzzlehttp/guzzle/src/CookieJar.php",
      "vendor/guzzlehttp/guzzle/src/Utils.php"
    ],
    "autoload_changed": false
  },
  "affected_package_paths": [
    "vendor/guzzlehttp/guzzle/src/*.php",
    "vendor/guzzlehttp/guzzle/composer.json"
  ]
}
```

---

## Runtime Changes Required

### 1. `patch-draft.php` must classify the remediation strategy

When producing a draft patch, the cloud pipeline must compute the diff between `library_version` and `patched_version` for the whole package and decide:

- If the diff is small and does not touch file additions/renames → emit `file_patch` entries.
- If the diff touches file structure or autoload maps → emit `vendor_replace_archive` with `upgrade_metadata`.

The `patch_type` field must be stored on every `files[i]` entry or at the top level.

### 2. `apply_single_patch()` in `patcher.php` must branch on `remediation_type`

Current logic:

```php
if ($fileType === 'patch') { ... }
elseif ($fileType === 'replace') { ... }
```

New logic:

```php
switch ($patch['remediation_type']) {
    case 'composer_update':
        // Run composer update via WP-CLI or spawned PHP process.
        // Validate exit code, rollback vendor dir on failure.
        break;
    case 'vendor_replace_archive':
        // Extract archive over vendor/package subtree.
        // Refresh autoload files if contract changed.
        break;
    case 'file_patch':
    case 'file_replace':
        // Existing logic.
        break;
}
```

### 3. Rollback must scope to the package subtree, not individual files

For `vendor_replace_archive`:
- Before applying, archive the entire affected subtree (`vendor/guzzlehttp/guzzle/`) to a rollback store.
- On failure, restore the full subtree atomically.
- Do not attempt per-file rollback for package-level replacements.

### 4. `manifest.php` must track per-package package boundaries

`WPIDS_Manifest` already reads `installed.json`. It can be extended to return:

```php
[
    'name' => 'guzzlehttp/guzzle',
    'version' => '7.4.2',
    'path' => 'vendor/guzzlehttp/guzzle',
    'autoload_type' => 'psr4' | 'classmap' | 'files',
    'source_files' => ['src/Client.php', 'src/CookieJar.php', ...]
]
```

This allows the patcher to know what "universe" of files belongs to each package without inspecting `composer.json` at runtime.

### 5. Health check must probe the patched package's entry points

A file patch to `vendor/guzzlehttp/guzzle/src/Client.php` must be validated by exercising a request path that forces WordPress's HTTP API (which may use Guzzle) to instantiate `Client`. This is more targeted than a homepage check.

The patch payload should carry an optional `probe` block:

```json
{
  "probe": {
    "type": "function_call",
    "function": "wp_remote_get",
    "arguments": {"url": "https://api.example.com/health"},
    "timeout_ms": 5000
  }
}
```

---

## Patch Application Tracking (Applied Patch Registry)

### Problem

After applying a patch, the WordPress instance needs a reliable, low-latency way to answer: **"Has this patch already been applied to this site?"** Without this, the hourly cron cannot skip already-patched CVEs, it cannot warn about staleness after plugin updates, and the user cannot see an accurate patch history in the admin UI.

A naive check (re-reading file hashes on every cron run) is expensive and fragile. A Supabase-backed registry provides the single source of truth, with file hashes as a secondary verification layer.

---

### Schema Addition: `patch_applied_registry`

```sql
CREATE TABLE IF NOT EXISTS public.patch_applied_registry (
    id                BIGSERIAL PRIMARY KEY,
    patch_id          VARCHAR(128) NOT NULL REFERENCES public.security_patches(patch_id),
    plugin_slug       VARCHAR(255) NOT NULL,
    plugin_version    VARCHAR(64)  NOT NULL,
    library_name      VARCHAR(255) NOT NULL,
    applied_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    applied_by        VARCHAR(32)  NOT NULL DEFAULT 'auto',
    -- applied_by values: 'auto' (cron), 'manual' (admin UI), 'rollback' (after re-apply following rollback)
    
    -- Snapshot of the patched files at the time of application.
    -- For file_patch: array of {path, pre_patch_hash, post_patch_hash}
    -- For vendor_replace_archive: {path, pre_patch_hash, post_patch_hash} for the root of the replaced subtree
    file_hashes       JSONB        NOT NULL,
    
    -- Outcome of the health check performed immediately after application
    health_check_passed BOOLEAN    NOT NULL DEFAULT true,
    
    -- If the patch was later rolled back, this is populated
    rolled_back_at    TIMESTAMPTZ,
    rollback_reason   VARCHAR(64),
    -- rollback_reason values: 'health_check_fail', 'manual_user', 'plugin_update', 'stability_demotion'
    
    UNIQUE(patch_id, plugin_slug)
);
```

---

### Runtime Write Flow (on successful apply)

```php
// After apply_single_patch() returns status === 'applied':
$registry = [
    'patch_id'            => $patch['patch_id'],
    'plugin_slug'         => dirname($plugin),
    'plugin_version'      => get_option('wpids_current_plugin_version', ''),
    'library_name'        => $patch['library_name'],
    'applied_by'          => 'auto',
    'file_hashes'         => $this->buildAppliedSnapshot($plugin_slug, $patch),
    'health_check_passed' => true,
];

// POST to Supabase endpoint (new script: scripts/patch-register.php)
// or via wp_remote_post to the cloud API.
```

`buildAppliedSnapshot()` computes the SHA-256 of every target file both before and after patching, storing the pair. This means:
- On the next cron run, the registry says "applied", so the patcher **can skip re-application**.
- If the user manually clicks Rollback, the pre-patch hash in the registry is the authoritative source for what to restore.
- If a plugin update overwrites files, the next cron run detects hash mismatches on re-read and can auto-rollback or re-apply.

---

### Runtime Read Flow (on cron start)

```php
$applied = get_option('wpids_applied_patches', []);
// Check local cache first
if (in_array($patch_id, $applied)) {
    continue; // Skip, already applied
}

// For belt-and-suspenders, verify a sample of file hashes
// against the Supabase registry for this patch_id + plugin_slug
$registry_record = wpids_fetch_registry($patch_id, $plugin_slug);
if ($registry_record && wpids_verify_file_hashes($plugin_slug, $registry_record['file_hashes'])) {
    update_option('wpids_applied_patches', array_merge($applied, [$patch_id]));
    continue;
}

// If registry says rolled_back_at is set, treat as not-applied
```

A local option key `wpids_applied_patches` caches the list of applied patch IDs between cron runs (with a TTL of 1 hour). Supabase is the durable source of truth; local cache is for speed.

---

## Rollback: Automatic and Manual

Rollback is a first-class operation, not an afterthought. It must be correct for both `file:patch`/`file:replace` and `vendor:replace_archive` strategies.

### Rollback Data Model

The existing `rollback.php` stores per-file pre-patch content in a WordPress option. This model is **extended** for package-level patches:

| Remediation Type | Pre-patch data stored | Restore method |
|---|---|---|
| `file_patch` / `file_replace` | `content` of each target file | Per-file `file_put_contents()` of the stored pre-patch content |
| `vendor_replace_archive` | Full archive (.zip or .tar.gz) of the entire affected subtree | Extract archive atomically over the subtree |
| `composer_update` | Full archive of the entire `vendor/` directory at pre-patch state | Full vendor directory restore (heaviest; fallback only) |

### Rollback Triggers

#### 1. Automatic: Health Check Failure

The existing `apply_single_patch()` already handles this:

```php
if (! $health['passed']) {
    foreach ($applied_files as $af) {
        $this->rollback->restore($plugin_slug, $af, $patch_id);
    }
    // If individual file restore fails:
    $this->zip_backup->restore_backup(); // full plugins dir restore
}
```

For `vendor_replace_archive`, rollback is:

```php
if ($patch['remediation_type'] === 'vendor_replace_archive') {
    $archive = $this->rollback->get_package_archive($plugin_slug, $patch_id);
    if ($archive) {
        $this->restore_archive($archive, $plugin_dir . '/' . $package_path);
    } else {
        $this->zip_backup->restore_backup(); // fallback
    }
}
```

#### 2. Manual: User Clicks "Rollback" in Admin UI

The admin patch history table shows each applied patch with a Rollback button. POSTing to `admin-post.php?action=wpids_rollback_patch` triggers:

```php
public function admin_rollback_patch() {
    $patch_id = $_POST['patch_id'] ?? '';
    $plugin_slug = $_POST['plugin_slug'] ?? '';

    if (empty($patch_id) || empty($plugin_slug)) {
        wp_die('Invalid request');
    }

    // Check nonce
    check_admin_referer('wpids_rollback_' . $patch_id);

    // Look up the registry entry
    $registry = wpids_fetch_registry($patch_id, $plugin_slug);
    $patch = wpids_load_patch_definition($patch_id);

    $msg = '';
    if ($patch['remediation_type'] === 'vendor_replace_archive') {
        $archive = get_option("wpids_rollback_archive_{$plugin_slug}_{$patch_id}");
        $msg = $this->restore_archive($archive, WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $package_path);
    } else {
        foreach ($registry['file_hashes'] as $entry) {
            $this->rollback->restore($plugin_slug, $entry['path'], $patch_id);
        }
        $msg = 'Files restored from backup.';
    }

    // Update registry
    wpids_update_registry($patch_id, $plugin_slug, [
        'rolled_back_at'  => current_time('mysql'),
        'rollback_reason' => 'manual_user',
    ]);

    // Update local applied cache
    $applied = get_option('wpids_applied_patches', []);
    $applied = array_diff($applied, [$patch_id]);
    update_option('wpids_applied_patches', array_values($applied));

    wp_redirect(add_query_arg(['page' => 'wpids-patches', 'msg' => urlencode($msg)], admin_url('admin.php')));
}
```

#### 3. Automatic: Plugin Update Detection

When a plugin is updated, WordPress fires `upgrader_process_complete`. The patch agent hooks this action:

```php
add_action('upgrader_process_complete', function($upgrader, $options) {
    if ($options['action'] === 'update' && $options['type'] === 'plugin') {
        // Find all patches applied to this plugin
        $applied = wpids_get_applied_patches_for_plugin($options['plugins'][0]);
        foreach ($applied as $patch_id) {
            // Re-evaluate: are the patched files still present and matching expected hashes?
            $registry = wpids_fetch_registry($patch_id, $options['plugins'][0]);
            if (!wpids_verify_file_hashes($plugin_slug, $registry['file_hashes'])) {
                // Files overwritten by update — auto-rollback and re-evaluate
                wpids_auto_rollback($patch_id, $plugin_slug);
                wpids_log_manual_reapply($patch_id, $plugin_slug, 'plugin_update');
            }
        }
    }
}, 10, 2);
```

---

## Rollback Architecture Details

### Pre-patch Backup Contract

Before any patch is applied, the patcher creates a **pre-patch backup snapshot** tied to the patch application attempt:

```php
$snapshot = [
    'patch_id'            => $patch_id,
    'plugin_slug'         => $plugin_slug,
    'remediation_type'    => $patch['remediation_type'],
    'files'               => [], // per-file snapshots
    'vendor_subtree'      => null, // path to .zip archive for vendor_replace_archive
    'created_at'          => current_time('mysql'),
];

foreach ($files as $file) {
    $target_path = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $file['path'];
    $snapshot['files'][] = [
        'path'         => $file['path'],
        'original_content' => file_get_contents($target_path),
        'original_hash'    => hash('sha256', file_get_contents($target_path)),
    ];
}

if ($patch['remediation_type'] === 'vendor_replace_archive') {
    $snapshot['vendor_subtree'] = $this->archive_subtree(
        WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $package_path
    );
}
```

This snapshot is stored **locally** in a WordPress option (with an expiry of 30 days, matching the existing rollback purge policy) and **remotely** in Supabase for cross-device admin UI access.

### Restore Sequence

```php
public function restore_patch(string $patch_id, string $plugin_slug, string $reason = 'manual_user'): array {
    $snapshot = $this->load_snapshot($patch_id, $plugin_slug);
    if (!$snapshot) {
        return ['status' => 'failed', 'error' => 'No snapshot found for rollback'];
    }

    $errors = [];
    switch ($snapshot['remediation_type']) {
        case 'vendor_replace_archive':
            if (!empty($snapshot['vendor_subtree'])) {
                $result = $this->restore_archive($snapshot['vendor_subtree'], $plugin_slug, $package_path);
                if (!$result['ok']) $errors[] = $result['error'];
            }
            break;

        default:
            foreach ($snapshot['files'] as $file_snapshot) {
                $target = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $file_snapshot['path'];
                $written = file_put_contents($target, $file_snapshot['original_content']);
                if ($written === false) $errors[] = "Failed to restore {$file_snapshot['path']}";
            }
            break;
    }

    wpids_update_registry($patch_id, $plugin_slug, [
        'rolled_back_at'  => current_time('mysql'),
        'rollback_reason' => $reason,
    ]);

    $applied = get_option('wpids_applied_patches', []);
    $applied = array_diff($applied, [$patch_id]);
    update_option('wpids_applied_patches', $applied);

    return [
        'status' => empty($errors) ? 'rolled_back' : 'partial',
        'errors' => $errors,
    ];
}
```

### Rollback Storage Constraints

- **Local option**: `wpids_rollback_snapshots` stores an array of snapshot objects. Each snapshot is roughly the size of the patched files. A typical single-file patch snapshot is < 50 KB. A `vendor_replace_archive` snapshot is the size of the extracted subtree (typically < 1 MB for one package).
- **Supabase**: A new table `patch_rollback_snapshots` mirrors the local store. This enables the premium Admin UI to present a Rollback button even when the local WP instance is unreachable (e.g., site down but user accesses remote dashboard).
- **Expiry**: Both local and remote snapshots are purged after 30 days via `wp_cron`. Once purged, manual rollback is no longer possible for that patch attempt.

---

## Schema Changes (No Backwards Compatibility Requirement)

Since backwards compatibility with the old schema is not required, the migration can break the old shape entirely rather than adding columns alongside. The new schema replaces the existing tables with richer versions from day one of the v2 rollout.

### Revised `security_patches`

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
    remediation_type       VARCHAR(32)  NOT NULL DEFAULT 'file_patch',
    upgrade_metadata       JSONB,
    composer_contract      JSONB,
    affected_package_paths TEXT[],
    files                  JSONB        NOT NULL,
    upgrade_priority       BOOLEAN      NOT NULL DEFAULT true,
    upgrade_failed         BOOLEAN      NOT NULL DEFAULT false,
    upgrade_failure_reason VARCHAR(64),
    diff_verification_hash VARCHAR(64),
    probe_spec             JSONB,
    created_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
```

### Revised `patch_outcomes`

```sql
CREATE TABLE IF NOT EXISTS patch_outcomes (
    id                  BIGSERIAL PRIMARY KEY,
    patch_id            VARCHAR(128) NOT NULL REFERENCES security_patches(patch_id),
    plugin_slug         VARCHAR(255) NOT NULL,
    plugin_version      VARCHAR(64),
    wp_version          VARCHAR(16),
    php_version         VARCHAR(16),
    site_env_hash       VARCHAR(64),
    remediation_type    VARCHAR(32)  NOT NULL DEFAULT 'file_patch',
    outcome             VARCHAR(32)  NOT NULL,
    failure_reason      VARCHAR(64),
    php_error           TEXT,
    http_check_ms       INTEGER,
    was_trial           BOOLEAN      NOT NULL DEFAULT false,
    applied_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
```

### New `patch_applied_registry`

```sql
CREATE TABLE IF NOT EXISTS patch_applied_registry (
    id                   BIGSERIAL PRIMARY KEY,
    patch_id             VARCHAR(128) NOT NULL REFERENCES security_patches(patch_id),
    plugin_slug          VARCHAR(255) NOT NULL,
    plugin_version       VARCHAR(64)  NOT NULL,
    library_name         VARCHAR(255) NOT NULL,
    applied_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    applied_by           VARCHAR(32)  NOT NULL DEFAULT 'auto',
    file_hashes          JSONB        NOT NULL,
    health_check_passed  BOOLEAN      NOT NULL DEFAULT true,
    rolled_back_at       TIMESTAMPTZ,
    rollback_reason      VARCHAR(64),
    UNIQUE(patch_id, plugin_slug)
);
```

### New `patch_rollback_snapshots`

```sql
CREATE TABLE IF NOT EXISTS patch_rollback_snapshots (
    id           BIGSERIAL PRIMARY KEY,
    patch_id     VARCHAR(128) NOT NULL REFERENCES security_patches(patch_id),
    plugin_slug  VARCHAR(255) NOT NULL,
    snapshot     JSONB        NOT NULL,
    archive_data BYTEA,  -- base64-encoded zip/tar.gz for vendor_replace_archive
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '30 days',
    
    UNIQUE(patch_id, plugin_slug)
);
```

Create index for expiry cleanup:

```sql
CREATE INDEX idx_rollback_expires ON patch_rollback_snapshots (expires_at);
```

A Supabase DB function (or scheduled job) purges expired snapshots nightly:

```sql
DELETE FROM patch_rollback_snapshots WHERE expires_at < NOW();
```

---

## Admin UI: Patch History and Rollback Button

The patch history screen (`admin/ui.php`) renders a table with one row per applied patch:

| Column | Data Source |
|---|---|
| CVE ID | `cve_id` from `security_patches` |
| Library | `library_name` |
| Plugin | `plugin_slug` |
| Applied | `applied_at` from `patch_applied_registry` |
| Status | Derived from `rolled_back_at` (rolled_back if set, else applied) |
| Health | `health_check_passed` from registry |

Each row has a **Rollback** button (if `rolled_back_at` is null and `applied_at` is within the last 30 days). Clicking it:

1. Confirms with a JS dialog: "Rolling back CVE-2022-29248 will restore original vendor files. Continue?"
2. Submits a POST to `admin-post.php?action=wpids_rollback_patch` with `patch_id`, `plugin_slug`, and `_wpnonce`.
3. Calls `WPIDS_Patcher::restore_patch()`.
4. On success, shows a WP admin notice: "Patch rolled back successfully."
5. On failure, shows: "Partial rollback. Some files could not be restored. Full plugins directory backup restored. Please contact support."
6. After rollback, re-runs CVE discovery and offers to re-apply the patch if a newer version is available.

---

## Cron Flow with Tracking Integration

```
hourly wp_cron
    │
    ▼
1. manifest.php: get_packages() → list of (package, version, plugin_slug)
    │
    ▼
2. cve-client.php: fetch_patches(packages) → list of eligible patch definitions
    │
    ▼
3. For each patch:
    │
    ├── check wpids_applied_patches (local cache)
    │       └── hit → skip this patch for this plugin
    │
    ├── check patch_applied_registry (Supabase)
    │       └── hit + hashes match → skip, update local cache
    │       └── hit + hashes mismatch → plugin was updated under us; auto-rollback then re-evaluate
    │
    ├── NOT applied → apply_single_patch()
    │       │
    │       ├── pre-patch: archive snapshot, store rollback data
    │       │
    │       ├── apply (file_patch / vendor_replace_archive / composer_update)
    │       │
    │       ├── post-patch: lint + health_check
    │       │       │
    │       │       ├── PASS:
    │       │       │       insert into patch_applied_registry (applied, not rolled_back)
    │       │       │       add to wpids_applied_patches cache
    │       │       │       log outcome 'applied'
    │       │       │
    │       │       └── FAIL:
    │       │               restore_patch() (auto-rollback)
    │       │               insert into patch_applied_registry (rolled_back_at = now, rollback_reason)
    │       │               remove from wpids_applied_patches cache
    │       │               log outcome 'rolled_back'
    │       │
    │       └── purge_old_snapshots(30d)
```

---

## Open Questions

1. **Can we run `composer update` on production sites?** Composer requires the `composer` binary and a `composer.json`/`composer.lock`. Bundled vendor installs do not have a usable `composer.json` for updates. A `vendor:replace_archive` approach (drop in a pre-built vendor subtree) is more reliable than `composer:update` for sites that don't have Composer in their runtime path.

2. **How do we regenerate autoload files after a package replacement?** Option A: ship `autoload_*.php` from the target `patched_version` inside the archive. Option B: run `composer dump-autoload` on a staging environment and include the regenerated autoload files in the patch payload. Option B is safer.

3. **What is the rollback contract for package-level patches?** Per-file rollback is atomic for single-file patches. For `vendor:replace_archive`, the entire subtree must be archived before replacement. This is a larger memory and disk footprint but is feasible because vendor subtrees for a single package are typically < 1 MB.

4. **How do we validate that an upgraded package does not break the parent plugin's autoload expectations?** The parent plugin may have PSR-4 prefix conflicts if the new package version changes namespaces. This requires a namespace-conflict check in the patch authoring pipeline.

5. **How does the Supabase registry handle multi-site WordPress installs?** The registry row is keyed by `patch_id + plugin_slug`. On multisite, each site has its own `wp_content` directory with its own set of plugins. The `site_env_hash` column already disambiguates sites. We should include a `blog_id` column in the registry for multisite clarity, or rely on `site_env_hash` alone and accept that one site running two versions of the same plugin (unusual but possible in multisite with symlinks) would need additional scoping.
