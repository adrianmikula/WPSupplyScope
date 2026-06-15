# WordPress Freemium Patch Plugin — Build & Compliance Skill

## Purpose

This skill governs how to build a WordPress plugin that:

1. Deploys file-level security patches into other plugins' bundled Composer (`vendor/`) dependencies
2. Passes WordPress.org free plugin directory review with zero rejections for trialware or telemetry violations
3. Produces two parallel, fully independent build outputs from one monorepo: a `.org`-clean free ZIP and a full-featured premium ZIP

Read this skill before writing any plugin code, any build script, any README, or any test.

---

## Foundational Architecture Rule

The free plugin and the premium plugin are **separate products that share utility code**. They are not one product with a gate. The WordPress.org reviewer reads code as if they are trying to find evidence of intentional restriction. Every decision must pass this test:

> "If I had never heard of this premium version, would this code make complete sense as a standalone product?"

If the answer is no, the code does not belong in the free build.

---

## Repository Layout

```
repo-root/
├── free/                          # Source of truth for the free plugin
│   ├── plugin-slug.php            # Main plugin file — no premium references, no loader block
│   ├── includes/
│   │   ├── patcher.php            # Core patch logic — always runs, no conditions
│   │   ├── manifest.php           # Reads vendor/composer/installed.json from each plugin
│   │   ├── cve-client.php         # Fetches CVE feed from your cloud API (serviceware)
│   │   ├── rollback.php           # Stores pre-patch file hashes; restores on failure
│   │   └── health-check.php       # Post-patch HTTP + PHP error log check
│   ├── admin/
│   │   ├── ui.php                 # Admin page — shows patch log, rollback button
│   │   ├── js/admin.js
│   │   └── css/admin.css
│   ├── readme.txt                 # Describes ONLY free-version behaviour
│   └── uninstall.php              # Cleans ONLY options the free version creates
│
├── premium/                       # Additive premium-only code — NEVER in free ZIP
│   ├── loader.php                 # Injected into main file by premium build only
│   ├── telemetry.php              # Patch outcome reporting to cloud stability DB
│   ├── stability-gate.php         # Reads stability DB; skips unstable patches
│   ├── soak-timer.php             # Waits N hours / N installs before applying
│   ├── canary.php                 # Applies to one site in fleet before rolling out
│   ├── schedule.php               # Business-hours-only patch window
│   └── js/admin-premium.js        # Premium UI controls
│
├── shared/                        # Pure utility code — may be included in both builds
│   ├── file-hash.php              # SHA-256 helpers — no business logic, no conditionals
│   ├── wp-compat.php              # WordPress API wrappers
│   └── http.php                   # wp_remote_get wrappers
│
├── scripts/
│   ├── build.sh                   # Produces both ZIPs; see Build Process section
│   └── preflight-check.sh         # Runs all grep checks before any submission
│
├── tests/
│   ├── bootstrap.php
│   ├── FreeTest*.php              # Tests only for free-version behaviour
│   └── PremiumTest*.php           # Tests for premium behaviour — excluded from free ZIP
│
├── docs/
│   └── releasing.md
│
├── sql/                           # Cloud DB schema (not distributed in plugin)
├── .distignore
└── .gitignore
```

---

## Free Version: What It Does and Does Not Do

### What It Does

- Runs hourly via `wp_cron` — no manual trigger required
- Discovers installed plugins and their `vendor/composer/installed.json` manifests
- Fetches CVE advisories from your cloud API (legitimate serviceware — processing cannot be done locally)
- For each matching CVE, downloads and applies the minimal file-level patch
- Pre-patch: stores SHA-256 hash of every target file
- Post-patch: runs HTTP health check (site returns 200) and checks PHP error log
- On failure: auto-rolls back to pre-patch file state
- Admin page shows: patch log, CVE ID, affected library, patch status, rollback button
- All patches applied immediately upon detection — no configurable delay

### What It Does Not Do (premium-only)

- No stability DB lookup before patching
- No soak period / wait-for-N-installs logic
- No business-hours scheduling
- No canary/fleet rollout
- No patch outcome telemetry sent to cloud
- No multi-site dashboard

The free version is a **complete, useful product**. It patches everything, immediately, with automatic rollback on failure. This is not a degraded experience — it is the simple mode. Premium adds intelligence and safety controls on top of that simple mode.

---

## The CVE Feed API — Serviceware Compliance

The plugin fetches CVE data from your cloud. This is explicitly permitted under WordPress.org Guideline 6 (Serviceware) because:

- The CVE correlation and patch lookup **cannot be done locally** — it requires a continuously updated database and patch authorship pipeline
- The API call performs **real processing** (CVE matching, patch retrieval), not license verification
- You must document this in `readme.txt` with a link to your Terms of Service and Privacy Policy

### API Call Rules for the Free Version

The API endpoint called by the free plugin must return only patch data. It must not:

- Return a field indicating whether the site is "licensed" or "premium"
- Return an empty or degraded response based on any site identifier
- Accept or store any site URL or identifying data beyond what is needed to return the patch

If your cloud API has a separate premium endpoint, it must be called exclusively from `premium/` code. The free version's `cve-client.php` must point to a public endpoint that works identically for all callers.

### What the Free API Endpoint May Receive

```
POST /v1/patch-manifest
{
  "packages": [
    { "name": "guzzlehttp/guzzle", "version": "6.5.2" },
    { "name": "monolog/monolog",   "version": "1.27.0" }
  ],
  "wp_version": "6.7",
  "php_version": "8.2"
}
```

`wp_version` and `php_version` are needed to return compatible patches. They are **environmental context**, not site identifiers. Do not send site URL, site name, admin email, or any other identifying field from the free plugin.

### What the Premium API Endpoint Additionally Sends (premium/ only)

```
{
  ...,
  "patch_outcome": "success",
  "patch_id": "guzzle-CVE-2024-XXXXX",
  "site_env_hash": "<sha256 of site URL — anonymised>",
  "rollback_triggered": false,
  "http_check_ms": 312
}
```

This telemetry call exists **only in `premium/telemetry.php`**. It must never appear in any free file.

---

## Rollback Architecture

Rollback is a core free feature, not a premium one. It must be fully implemented in `includes/rollback.php`. Rules:

- Before patching any file, compute and store `sha256_file( $target_path )` in a WordPress option keyed by `{plugin_slug}:{relative_path}:{patch_id}`
- After patching, verify the result hash matches the expected post-patch hash
- If verification fails, or if the post-patch health check fails, restore from the stored pre-patch content immediately
- Expose a manual rollback button in the admin UI for any successfully applied patch
- Store rollback data for 30 days, then purge via `wp_cron`

Do not add any field, constant, or comment in rollback.php that implies rollback data is also sent to a cloud service. That reporting belongs only in `premium/telemetry.php`.

---

## Code Smell Rules Specific to This Plugin

These extend the general rules in `docs/wordpress_freemium_structure.md` and are specific to a patch-deployment plugin's unique surface area.

### 1. No stability-related fields anywhere in free code

Any field name, array key, constant, or comment that implies a "stability score", "soak period", "failure rate", or "confidence threshold" is a premium concept and must not appear in free code — not even as an unused variable or a zero-defaulted constant.

**Bad in any free file:**
```php
$stability_score   = 0;    // set by premium
$soak_hours        = 0;    // premium only
$min_deployments   = 0;    // unused in free
define( 'MYPLUGIN_SOAK_DEFAULT', 0 );
```

**Good:** These identifiers do not exist anywhere in free code.

### 2. No scheduling fields or business-hours logic in free code

The free version always patches immediately when a CVE is detected. Any constant, option, or UI element that implies a configurable patch window — even one that defaults to "always" — is a red flag.

**Bad:**
```php
$patch_window_start = get_option( 'myplugin_window_start', '00:00' );
$patch_window_end   = get_option( 'myplugin_window_end',   '23:59' );
if ( $this->within_window( $patch_window_start, $patch_window_end ) ) {
    $this->apply_patch( $patch );
}
```

**Good:**
```php
$this->apply_patch( $patch );
```

### 3. No fleet / multi-site fields in free code

Canary rollout, fleet targeting, and site grouping are premium concepts. No option key, function name, or data structure in free code should suggest these exist.

**Bad:**
```php
$fleet_mode    = false;   // premium sets this true
$canary_site   = false;   // premium canary logic
$site_group_id = null;    // for fleet targeting
```

### 4. No telemetry option registration in free code

`register_setting()`, `add_option()`, `update_option()`, or any option name that contains "telemetry", "reporting", "outcome", or "stability" must not appear in free code, even to register a default-false toggle.

**Bad in free admin/ui.php:**
```php
register_setting( 'myplugin', 'myplugin_telemetry_enabled' );
```

**Good:** This option does not exist in free code. It is created and managed entirely within `premium/telemetry.php`.

### 5. No filters designed as premium extension points

Do not add `apply_filters()` hooks whose sole purpose is to allow premium code to override the patching behaviour.

**Bad:**
```php
$should_patch = apply_filters( 'myplugin_should_patch', true, $patch );
```

**Good (legitimate developer hook):**
```php
do_action( 'myplugin_patch_applied', $patch_id, $plugin_slug, $result );
```

The `do_action` fires after the fact and serves legitimate use cases (logging, custom alerting) for free users. The `apply_filters` above only makes sense if something else overrides it — which signals premium gating.

### 6. No `is_premium()` function or equivalent in free code

Not even as a stub that always returns false. Its presence implies premium awareness.

**Bad:**
```php
function myplugin_is_premium() {
    return defined( 'MYPLUGIN_PREMIUM' ) && MYPLUGIN_PREMIUM;
}
```

### 7. Cloud API response must not return premium fields to free code

If your API returns a JSON object that includes fields like `stability_score`, `recommended_delay_hours`, or `soak_required`, and your free plugin's `cve-client.php` receives and ignores those fields, the ignored fields are still visible in the code. Either:

- Use separate API endpoints for free and premium (preferred), or
- Ensure the free endpoint's response schema contains no premium concepts at all

### 8. `readme.txt` must not describe premium behaviour

The `readme.txt` shipped in the free ZIP must describe exactly what the free plugin does. Do not mention stability gating, soak periods, fleet management, telemetry, or scheduling — even to say they are available in a paid version. An external link to your website where you describe those features is acceptable. A description of them inside `readme.txt` is not.

**Acceptable upsell in readme.txt:**
```
== Upgrade ==
Additional patch management controls are available at https://yoursite.com/pro
```

**Not acceptable:**
```
= Pro Features =
* Stability gating: skip patches with >2% failure rate
* Soak period: wait 500 installs before auto-applying
```

### 9. `uninstall.php` must not clean up premium options

Only clean up options that the free plugin itself creates. Premium options are created and cleaned up by `premium/loader.php` or a premium-specific uninstall hook.

**Bad:**
```php
delete_option( 'myplugin_telemetry_enabled' );   // premium only
delete_option( 'myplugin_soak_hours' );           // premium only
```

**Good:**
```php
delete_option( 'myplugin_patch_log' );
delete_option( 'myplugin_rollback_store' );
delete_option( 'myplugin_last_run' );
```

---

## Build Process

### Single command produces both ZIPs

```bash
./scripts/build.sh
```

Outputs:
- `build/{plugin-slug}.zip` — WordPress.org free version
- `build/{plugin-slug}-premium.zip` — premium version

### Free build exclusions (enforced via `.distignore`)

```
premium/
tests/
docs/
sql/
.env*
vendor/
composer.json
composer.lock
*.sh
.gitignore
.distignore
```

### Premium build additions

The build script for the premium ZIP:
1. Starts from the free source
2. Overlays the `premium/` folder
3. Injects the premium loader block into the main plugin file (not present in free source — injected at build time)
4. Bakes premium API endpoint URL and credentials from `.env` into a `config.php` that is excluded from the free ZIP

The premium loader block injected into the main file:
```php
// Premium module — injected by build process
if ( file_exists( MYPLUGIN_DIR . 'premium/loader.php' ) ) {
    require_once MYPLUGIN_DIR . 'premium/loader.php';
}
```

This block must **not** exist in the shared source. It is inserted at build time only into the premium ZIP.

---

## Pre-Submission Grep Checklist

Run `./scripts/preflight-check.sh` against the built free ZIP before every submission. All checks must return zero matches.

```bash
#!/bin/bash
DIR="build/{plugin-slug}"

echo "=== Tiering language ==="
grep -r "free version"       "$DIR" && echo "FAIL"
grep -r "premium only"       "$DIR" && echo "FAIL"
grep -r "premium module"     "$DIR" && echo "FAIL"
grep -r "pro version"        "$DIR" && echo "FAIL"
grep -r "unlock"             "$DIR" && echo "FAIL"
grep -r "upgrade"            "$DIR" && echo "FAIL: verify any match is external link only"
grep -ri "premium"           "$DIR" && echo "FAIL: catch-all"

echo "=== Premium concept identifiers ==="
grep -ri "stability.score\|soak.hour\|soak.period\|min.deploy\|canary\|fleet.mode\|patch.window\|telemetry" "$DIR" && echo "FAIL"

echo "=== Suspicious filters ==="
grep -r "apply_filters.*should_patch"  "$DIR" && echo "FAIL"
grep -r "apply_filters.*patch_window"  "$DIR" && echo "FAIL"
grep -r "apply_filters.*soak"          "$DIR" && echo "FAIL"
grep -r "apply_filters.*stability"     "$DIR" && echo "FAIL"

echo "=== Premium options registered in free code ==="
grep -r "telemetry_enabled\|soak_hours\|canary_site\|fleet_mode\|stability_threshold" "$DIR" && echo "FAIL"

echo "=== is_premium stub ==="
grep -r "is_premium\|IS_PREMIUM\|MYPLUGIN_PREMIUM" "$DIR" && echo "FAIL"

echo "=== Premium folder present ==="
ls "$DIR/premium" 2>/dev/null && echo "FAIL: premium/ found in free ZIP"

echo "=== readme.txt premium feature descriptions ==="
grep -i "stability.gat\|soak.period\|fleet\|canary\|business.hours\|patch.window" "$DIR/readme.txt" && echo "FAIL"

echo "=== Unused localised JS keys ==="
# Adapt namespace prefix to your plugin
grep -o "'[a-zA-Z]*'\s*=>" {plugin-slug}.php \
  | sed "s/'//g; s/\s*=>//g" \
  | while read key; do
      grep -q "pluginData\.$key" admin/js/admin.js \
        || echo "UNUSED localised key: $key"
    done

echo "=== config.php in free ZIP must not contain premium API keys ==="
unzip -p "build/{plugin-slug}.zip" {plugin-slug}/config.php 2>/dev/null \
  | grep -i "premium\|telemetry\|stability" && echo "FAIL"

echo "=== Done. Zero output above means ready to submit. ==="
```

---

## Manual Checks Before Every Submission

- [ ] `includes/cve-client.php` sends no site URL, admin email, or licence identifier
- [ ] `includes/cve-client.php` API endpoint works identically for all sites — no server-side tier check
- [ ] `includes/rollback.php` contains no cloud-reporting code — only local file restoration
- [ ] `admin/ui.php` shows patch log and rollback button only — no stability settings, no scheduling UI, no telemetry toggle
- [ ] `admin/js/admin.js` contains no references to premium JS functions
- [ ] Main plugin file contains no premium loader block
- [ ] `uninstall.php` deletes only options created by free code
- [ ] `readme.txt` accurately describes only free-version behaviour
- [ ] No test file references a stability score, soak period, canary, or fleet concept
- [ ] Run Plugin Check (the official WP.org checker plugin) on a clean install with the free ZIP
- [ ] Unzip the free ZIP and `find . -name "*.php" | xargs grep -li "premium"` returns zero results

---

## WordPress.org Serviceware Documentation Required in readme.txt

Because the plugin calls an external API, `readme.txt` must include:

```
== External Services ==

This plugin connects to [YourService] (https://yoursite.com) to retrieve
security patch data for WordPress plugin dependencies. This connection is
required for the plugin to function — patch intelligence cannot be computed
locally. No personally identifiable information is transmitted. The data sent
includes: Composer package names and versions, WordPress version, PHP version.

Terms of Service: https://yoursite.com/terms
Privacy Policy:   https://yoursite.com/privacy
```

Omitting this section will cause rejection under Guideline 6.

---

## Naming Conventions

- Plugin slug: must not contain "free", "premium", "pro", or "lite"
- Constants: prefix everything with your plugin's unique uppercase slug (e.g. `WPDP_` for "WP Dep Patcher")
- Option names: same prefix, snake_case
- Function names: same prefix, snake_case
- All PHP files: single-line ABSPATH guard — `if ( ! defined( 'ABSPATH' ) ) exit;`
- Hooks: `register_activation_hook( WPDP_PLUGIN_FILE, ... )` — never `__FILE__`

---

## References

- [WordPress.org Plugin Directory Guidelines](https://developer.wordpress.org/plugins/wordpress-org/detailed-plugin-guidelines/)
- [Guideline 5: No Trialware](https://developer.wordpress.org/plugins/wordpress-org/plugin-guideline-5-no-trialware-or-locked-features/)
- [Guideline 6: Serviceware](https://developer.wordpress.org/plugins/wordpress-org/plugin-guideline-6-serviceware/)
- [Plugin Check (official WP.org checker)](https://wordpress.org/plugins/plugin-check/)
- [WPSlowPluginScanner repo — general freemium structure](https://github.com/adrianmikula/WPSlowPluginScanner/blob/main/docs/wordpress_freemium_structure.md)
- [OSV.dev — open source vulnerability database](https://osv.dev)
- [Packagist Security Advisories](https://packagist.org/advisories)