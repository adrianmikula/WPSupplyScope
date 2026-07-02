---
# 8. Theme Patch Support
> **MVP Priority:** Optional  
> **Depends on:** #4, #5, #6  
>  
> Extend the patch deployment engine from plugins to themes. Low effort since the core patcher is asset-agnostic; requires schema and manifest extensions.
---


## Problem Statement

The current patch deployment engine targets **plugins** exclusively. `WPIDS_Manifest::get_packages()` only scans active plugins, and the patch payload schema keys everything to a `plugin` file path (e.g., `woocommerce/woocommerce.php`). WordPress themes, however, can also bundle Composer dependencies in their own `vendor/` directories and are equally susceptible to CVEs in bundled libraries. A site running a vulnerable theme with no plugin-level exposure receives no protection today.

Theme patch support requires addressing three concrete gaps:

1. **Discovery** — the manifest scanner must enumerate active themes alongside plugins.
2. **Remediation routing** — the patcher must be able to write into `wp-content/themes/` with the same safety guarantees (pre-patch snapshot, rollback, health check) it currently provides for `wp-content/plugins/`.
3. **Schema and UI** — the patch payload, Supabase tables, and admin UI must distinguish themes from plugins without breaking the existing plugin pipeline.

---

## How WordPress Themes Are Structured

A typical Composer-enabled theme inside `wp-content/themes/` looks like:

```
wp-content/themes/my-theme/
├── vendor/
│   ├── composer/
│   │   ├── installed.json
│   │   ├── autoload_psr4.php
│   │   ├── autoload_classmap.php
│   │   └── ...
│   ├── guzzlehttp/
│   │   └── guzzle/
│   │       ├── src/
│   │       └── ...
│   └── ...
├── composer.json        ← usually NOT committed (theme distributes vendor/)
├── composer.lock        ← usually NOT committed
└── style.css            ← theme bootstrap (required by WordPress)
```

Key characteristics that mirror plugins:

- `vendor/` is **static, version-pinned, and committed** to the theme repo. There is no `composer install` step on production for most theme distributions.
- `vendor/composer/installed.json` is the runtime ground truth for package versions.
- Autoload files are generated at build time and may contain version checksums in `autoload_static.php`.
- Patching a file inside `vendor/guzzlehttp/guzzle/src/` requires the same subtree-level rollback and autoload-refresh logic defined in `docs/roadmap/composer_vendor_patching.md`.

The only structural difference from plugins is the **theme bootstrap file** (`style.css` with `Theme Name:` header, rather than a PHP plugin header). WordPress loads themes via `wp-content/themes/<slug>/style.css`.

---

## How Existing Remediation Strategies Map to Themes

The `remediation_type` decisions in `composer_vendor_patching.md` apply identically to themes. No new strategy is required:

| Strategy | Applicable to Themes | Notes |
|---|---|---|
| `file_replace` whole PHP file | Yes | Same class-structure risk |
| `file_patch` unified diff | Yes | Same fragility across versions |
| `vendor_replace_archive` | Yes | Replace entire `vendor/<vendor>/<package>/` subtree inside theme |
| `composer_update` | Marginal | Themes may not have a usable `composer.json` on the production site; `vendor_replace_archive` is preferred |

The decision tree from the Composer patching roadmap applies verbatim:

```
CVE discovered for vendor/package in theme
    │
    ▼
patched_version available in advisory?
    │
    ├── NO  → file:patch (LLM-generated diff)
    │
    └── YES
            │
            ▼
        Does the diff touch file additions/renames?
            │
            ├── NO  → file:patch MAY be safe
            │
            └── YES → vendor_replace_archive
```

---

## Metadata Gaps: What the Current Schema Does Not Capture

The existing `security_patches` row stores `plugin` as a single string (e.g., `woocommerce/woocommerce.php`). To support themes without breaking the plugin column, we extend rather than replace:

### Per-patch additions

| New Field | Type | Purpose |
|---|---|---|
| `theme` | `string?` | Theme bootstrap path (e.g., `my-theme/style.css`). Mutually exclusive with `plugin`. The patcher uses this to resolve the target root directory. |
| `theme_slug` | `string?` | Derived from `theme` (dirname). Allows the patcher to short-circuit path resolution. |
| `asset_type` | `"plugin"` / `"theme"` | Disambiguates whether this patch targets a plugin or a theme. Defaults to `plugin` for backwards compatibility. |
| `asset_path` | `string` | The relative path inside `wp-content/` to the asset root (e.g., `plugins/woocommerce` or `themes/my-theme`). Computed from `plugin` or `theme` at application time. |

### Example enriched patch entry

```json
{
    "patch_id": "guzzle-CVE-2024-0001",
    "cve_id": "CVE-2024-0001",
    "library": "guzzlehttp/guzzle",
    "plugin": null,
    "theme": "my-theme/style.css",
    "theme_slug": "my-theme",
    "asset_type": "theme",
    "asset_path": "themes/my-theme",
    "remediation_type": "vendor_replace_archive",
    "upgrade_metadata": {
        "package_name": "guzzlehttp/guzzle",
        "old_version": "7.4.2",
        "new_version": "7.4.3",
        "dist_url": "https://api.github.com/repos/guzzle/guzzle/tarball/7.4.3",
        "dist_shasum": "a1b2c3d4...",
        "autoload_changed": false
    },
    "files": []
}
```

For backwards compatibility, patches that omit `theme` and `asset_type` default to `asset_type: "plugin"` and resolve `asset_path` from `plugin` as today.

---

## Runtime Changes Required

### 1. `WPIDS_Manifest::get_packages()` must enumerate themes

Current logic only scans `wpids_get_active_plugins()`. A new method (or an extended `get_packages()`) must also call `wp_get_themes()` and inspect each active theme's `vendor/composer/installed.json`.

Decision point: **extend `get_packages()` or add a new method?**

Extending `get_packages()` with an optional `$types` parameter is the cleanest:

```php
public function get_packages( array $types = array( 'plugin', 'theme' ) ) {
    $packages = array();

    if ( in_array( 'plugin', $types, true ) ) {
        $packages = array_merge( $packages, $this->scan_plugins() );
    }
    if ( in_array( 'theme', $types, true ) ) {
        $packages = array_merge( $packages, $this->scan_themes() );
    }

    return $packages;
}
```

Each returned package record must include an `asset_type` field and a `dir` field (full filesystem path) so downstream consumers can resolve paths without re-parsing `plugin`/`theme`.

### 2. The patcher must resolve the target root directory from `asset_type`

Currently `apply_single_patch()` hardcodes:

```php
$target_path = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $path;
```

This must become:

```php
$asset_root = $this->resolve_asset_root( $patch );
$target_path = $asset_root . '/' . $path;
```

Where `resolve_asset_root()` returns:

- `WP_PLUGIN_DIR . '/' . dirname( $patch['plugin'] )` for `asset_type === 'plugin'`
- `WP_CONTENT_DIR . '/themes/' . $patch['theme_slug']` for `asset_type === 'theme'`

WP_CONTENT_DIR is `wpids_get_content_dir()` or a direct constant; `WP_PLUGIN_DIR` is already used throughout.

### 3. `WPIDS_Package_Patcher` must accept theme plugin_slugs

The new `package-patcher.php` resolves the target directory from `WP_PLUGIN_DIR . '/' . $plugin_slug`. This must be generalized to accept an arbitrary asset root path, not assume `plugins/`:

```php
public function apply_vendor_replace_archive( array $patch, string $plugin_slug, string $asset_root = '' ): array
```

For themes, the caller passes `WP_CONTENT_DIR . '/themes/my-theme'` as `$asset_root`. The package path resolution (`vendor/guzzlehttp/guzzle`) remains identical.

### 4. Rollback paths must be asset-aware

`WPIDS_Rollback::store_pre_patch()` keys entries as `{plugin_slug}:{relative_path}:{patch_id}`. For themes this becomes `{theme_slug}:{relative_path}:{patch_id}`. The key format already supports arbitrary slugs — no rename needed — but the admin UI and any display logic must not assume the slug is a plugin.

### 5. Discovery cron must include themes

`wpids_do_discovery()` in `free/wp-insecure-dependency-scanner.php` calls `$manifest->get_packages()` with no type filter. Once `get_packages()` includes themes by default, discovery automatically picks up theme vulnerabilities. No cron change required if the manifest default is broadened.

If a staggered rollout is preferred (themes after plugins are stable), use a filter:

```php
$types = apply_filters( 'wpids_scan_asset_types', array( 'plugin', 'theme' ) );
$packages = $manifest->get_packages( $types );
```

### 6. Health check probes may need theme-specific targets

The existing `WPIDS_Health_Check` checks the homepage and PHP error logs. A theme patch that touches template files or theme functions may require probes that exercise those templates. The `probe_spec` JSONB column already supports arbitrary probe configurations (path, function_call, expect_response_contains), so no schema change is needed — only payload enrichment by the patch authorship pipeline.

---

## Rollback Considerations

Rollback semantics are identical for themes and plugins, with one caveat:

- **Active theme switching**: if the patched theme is the active theme, a rollback that deletes or corrupts a template file could break the site's front-end. This is already true for plugins, but themes have a higher blast radius because template files are loaded on every page request.
- Mitigation: the existing `WPIDS_ZipBackup` creates a full `wp-content/plugins/` backup before any patch. This should be broadened to `wp-content/` (or at least `wp-content/themes/`) when a theme patch is about to be applied. The simplest implementation is a flag on `WPIDS_ZipBackup::create_backup( $scope = 'plugins' )` that, when set to `'full'`, zips `wp-content/` instead.

```php
public function create_backup( $scope = 'plugins' ) {
    $source_dir = $scope === 'full' ? WP_CONTENT_DIR : WP_PLUGIN_DIR;
    $prefix     = $scope === 'full' ? 'content' : 'plugins';
    // ... rest unchanged
}
```

The premium/cloud `patch_rollback_snapshots` table already stores arbitrary `archive_data BYTEA`, so no schema change is needed there.

---

## Admin UI Changes

`admin/ui.php` renders two tables:

1. **Available Patches** — shows CVE, Library, Plugin, Severity, Actions.
2. **Patch Log** — shows CVE, Library, Plugin/Theme, Date, Status, Rollback button.

Both tables use the `plugin` column for display. The minimum viable change:

- In Available Patches: if `asset_type === 'theme'`, display the theme name (from `wp_get_theme( $theme_slug )->get( 'Name' )`) instead of the plugin name.
- In Patch Log: same substitution.
- The Rollback button already works through `WPIDS_Rollback::restore()`, which is asset-agnostic. The package-archive rollback path in the updated `handle_rollback()` also works once it reads `theme_slug` instead of `plugin_slug`.

No changes to the Apply form are needed — it submits `patch_id` only, and the patcher resolves the asset at runtime.

---

## Schema Changes

No table replacement is required. The following ALTER TABLE additions to `security_patches` cover themes:

```sql
ALTER TABLE public.security_patches
    ADD COLUMN IF NOT EXISTS asset_type   VARCHAR(32)  NOT NULL DEFAULT 'plugin',
    ADD COLUMN IF NOT EXISTS asset_path   VARCHAR(255),
    ADD COLUMN IF NOT EXISTS theme        VARCHAR(255),
    ADD COLUMN IF NOT EXISTS theme_slug   VARCHAR(255);

CREATE INDEX IF NOT EXISTS idx_asset_type ON public.security_patches (asset_type);
CREATE INDEX IF NOT EXISTS idx_theme_slug ON public.security_patches (theme_slug);
```

The `eligible_*_patches` views must expose the new columns:

```sql
CREATE OR REPLACE VIEW public.eligible_stable_patches
AS SELECT
    ppv.plugin_slug,
    ppv.plugin_version,
    ppv.patch_id,
    sp.cve_id,
    sp.library_name,
    sp.patched_version,
    sp.remediation_type,
    sp.asset_type,
    sp.asset_path,
    sp.theme,
    sp.theme_slug,
    sp.upgrade_metadata,
    sp.files,
    sp.upgrade_priority,
    COALESCE(ps.failure_rate, 0) AS failure_rate
FROM public.patch_plugin_versions ppv
JOIN public.security_patches sp ON sp.patch_id = ppv.patch_id
LEFT JOIN public.patch_stability ps ON ps.patch_id = sp.patch_id
WHERE sp.status = 'stable'
  AND ppv.is_applicable = true;
```

The `patch_plugin_versions` table name is a misnomer once themes are included, but renaming it is a breaking change. Keep the name for now and document that `plugin_slug` in that table means "asset slug" going forward.

---

## Script-Side Changes

### `cve-create-draft.php` / `patch-draft.php`

The cloud-side draft generation script currently assumes plugins. When fetching a package manifest, it must accept either asset type:

```php
$asset_type   = $patch['asset_type'] ?? 'plugin';
$asset_slug   = $asset_type === 'theme'
    ? $patch['theme_slug']   ?? ''
    : dirname( $patch['plugin'] ?? '' );
```

The resulting `upgrade_metadata` and `affected_package_paths` are identical for themes and plugins — only the asset context changes.

### `patch-promote.php` / `patch-review.php`

These scripts operate on `security_patches` rows and do not care about asset type. No changes needed.

---

## Plugin Update Detection → Generalize to Asset Update Detection

The `upgrader_process_complete` handler in `free/wp-insecure-dependency-scanner.php` currently clears the applied-patches cache for updated plugins. It must also handle theme updates:

```php
add_action( 'upgrader_process_complete', function( $upgrader, $options ) {
    if ( ! isset( $options['action'], $options['type'] ) ) {
        return;
    }

    if ( $options['action'] !== 'update' ) {
        return;
    }

    $asset_slugs = array();

    if ( $options['type'] === 'plugin' && ! empty( $options['plugins'] ) ) {
        foreach ( $options['plugins'] as $plugin_file ) {
            $asset_slugs[] = dirname( $plugin_file );
        }
    } elseif ( $options['type'] === 'theme' && ! empty( $options['themes'] ) ) {
        foreach ( $options['themes'] as $theme_slug ) {
            $asset_slugs[] = $theme_slug;
        }
    }

    if ( empty( $asset_slugs ) ) {
        return;
    }

    $patcher        = new WPIDS_Patcher();
    $applied_cache  = get_option( 'wpids_applied_patches', array() );
    $changed        = false;

    foreach ( $asset_slugs as $slug ) {
        foreach ( $applied_cache as $idx => $cache_key ) {
            if ( strpos( $cache_key, $slug . ':' ) === 0 ) {
                unset( $applied_cache[ $idx ] );
                $changed = true;
            }
        }
    }

    if ( $changed ) {
        update_option( 'wpids_applied_patches', array_values( $applied_cache ) );
    }
}, 10, 2 );
```

---

## Testing Plan

### Unit tests (new file: `tests/ThemePatcherTest.php`)

| Test | What it verifies |
|---|---|
| `scan_themes_returns_packages_with_asset_type_theme` | `WPIDS_Manifest::get_packages(['theme'])` populates `asset_type`, `theme_slug`, `dir` |
| `scan_themes_skips_themes_without_vendor` | Themes without `vendor/composer/installed.json` are excluded |
| `resolve_asset_root_returns_plugins_dir_for_plugin` | Plugin patch resolves to `WP_PLUGIN_DIR . '/slug'` |
| `resolve_asset_root_returns_themes_dir_for_theme` | Theme patch resolves to `WP_CONTENT_DIR . '/themes/slug'` |
| `apply_single_patch_routes_to_correct_root` | A `file_replace` patch with `asset_type: theme` writes to the theme directory |
| `apply_vendor_replace_archive_works_for_theme_dir` | `WPIDS_Package_Patcher` replaces subtree under `themes/my-theme/vendor/` |
| `plugin_update_handler_clears_plugin_cache` | Existing behaviour preserved |
| `theme_update_handler_clears_theme_cache` | New handler invalidates theme entries in `wpids_applied_patches` |

### Integration considerations

- `tests/_fixtures/plugins/sample-plugin/` already exists for plugin tests. Create a parallel `tests/_fixtures/themes/sample-theme/` with a `style.css` header and a `vendor/composer/installed.json`.
- The `WP_PLUGIN_DIR` constant must remain unchanged for plugin tests; theme tests should use `WP_CONTENT_DIR . '/themes'` for fixture placement.

---

## Open Questions

1. **Should theme scanning be on by default in `get_packages()`?**
   - Pro: zero-config, catches theme vulnerabilities immediately.
   - Con: sites with many heavy themes may see longer discovery cycles and more false positives. An opt-in filter (`wpids_scan_asset_types`) is the safer default.

2. **How does the patch authorship pipeline know whether a library is bundled in a plugin or a theme?**
   - The agent reports `asset_type` alongside the package manifest. The cloud uses this to group CVEs and target the correct remediation strategy. This is a data-pipeline change, not a schema change.

3. **What is the rollback scope for a theme patch during an active theme update?**
   - If a user updates a theme via `wp-admin`, WordPress first deletes the old theme directory and then extracts the new one. Our pre-patch snapshot (stored in `wpids_rollback_store` or `patch_rollback_snapshots`) survives this, but the files it references will be gone. The `upgrader_process_complete` hook must fire *before* we try to roll back, so we can detect the update and mark the patch as needing re-evaluation rather than attempting to restore files that no longer exist.

4. **Should `patch_plugin_versions` be renamed to `patch_asset_versions`?**
   - Renaming avoids confusion but requires a Supabase migration. Recommend keeping the old name and adding a comment: "plugin_slug means asset slug (plugin or theme slug)." A rename can be done in a later migration without data loss.

5. **Does WordPress.org theme review policy restrict file modification inside themes the same way it does for plugins?**
   - Themes on wordpress.org undergo the same review process. A plugin that modifies theme files needs the same explicit disclosure. Consider adding a `theme_patching_consent` option (default off) that the user must enable before theme patches are applied, analogous to how some security plugins require explicit consent for file modification.

---

## Sequencing

1. **Phase 0 (schema + manifest)** — Add `asset_type`/`asset_path` columns to `security_patches`. Extend `WPIDS_Manifest::get_packages()` with `scan_themes()`. Unit tests pass.
2. **Phase 1 (patcher routing)** — Generalize path resolution in `WPIDS_Patcher` and `WPIDS_Package_Patcher`. Add theme fixture. Unit + integration tests pass.
3. **Phase 2 (rollback + zip scope)** — Add `$scope` parameter to `WPIDS_ZipBackup::create_backup()`. Update `upgrader_process_complete` handler.
4. **Phase 3 (admin UI)** — Theme name display, rollback button parity.
5. **Phase 4 (cloud pipeline)** — Update `patch-draft.php` and eligible views. Deploy with `asset_type` filter defaulting to `['plugin']`; flip to `['plugin', 'theme']` after one stable release.
