# Finding Test Plugins for Each Scan Type

This document provides strategies for locating WordPress plugins that reliably exercise
every scan channel in WP Insecure Dependency Scanner: CVE/OSV, source code, AST,
JS libraries, and patch velocity.

Last refreshed: 2026-07-04

---

## Lightweight Operation Principles

When testing externally-managed systems (WordPress.org plugin repo, Packagist,
WPScan, OSV.dev), keep these rules in mind to avoid triggering rate limits,
WAF blocks, or automated abuse detection:

- Run discovery **manually** rather than in tight loops. One targeted check per
  scan type is enough — the goal is a single plugin that reliably flips each
  result bit from false to true.
- Separate direct HTTP fetches by at least 2–3 seconds. If you script a batch,
  add `sleep 2` or `sleep 3` between requests.
- Prefer **static inspection** over API calls: download a zip, unzip, and grep
  locally. This is quieter than hitting Wordfense/Patchstack search endpoints
  repeatedly.
- Never poll for discovery (e.g. `while` loops or file watchers checking
  `debug.log` every 100 ms). After running a scan, wait for completion or use a
  single log tail.
- Public vulnerability databases (OSV.dev, Packagist, WPScan) are shared
  infrastructure. A single hourly check is sufficient; do not hammer them with
  parallel fire-and-forget requests.
- OSV.dev is already used internally by the plugin at scan time. Repeat your
  manual OSV checks at a different cadence — do not re-run the integration test
  in a tight `--watch` loop.

---

## 1. CVE / OSV (Composer Dependencies)

These plugins must include a `composer.json` with a dependency that OSV.dev tracks.

**How to identify specific plugins right now (July 2026):**

1. Use Packagist to find packages with known advisories:
   - Visit `https://packagist.org/packages/firebase/php-jwt` — scroll to "Security Advisories"; any version < 7.0.0 is affected.
   - Visit `https://packagist.org/packages/guzzlehttp/guzzle` — advisories section shows CVEs affecting 6.x.
   - Visit `https://packagist.org/packages/symfony/http-kernel` — advisories section shows CVEs.

2. Use GitHub Advisory Database to find affected packages:
   - `https://github.com/advisories?query=ecosystem%3APackagist`
   - Filter by recent (2025–2026); note **package name** and **fixed version** from each advisory.

3. Use OSV.dev directly:
   - `https://osv.dev/list?ecosystem=Packagist`
   - Filter by date (2025–2026) and search for known targets: `firebase/php-jwt`, `guzzlehttp/guzzle`, `symfony/...`.
   - Each OSV entry lists `affected[].versions` and `fixed` version — use the package name + fixed version.

**Known reliable targets (July 2026):**
- `firebase/php-jwt` (all 1.x–6.x affected; fixed 7.0.0)
- `guzzlehttp/guzzle` (multiple CVEs on 6.x)
- `symfony/http-kernel`, `symfony/http-foundation` (multiple CVEs)

**WordPress plugins that ship vendor with vulnerable deps:**
- Any plugin that bundles the above in a `vendor/` directory (e.g., premium plugins shipping `firebase/php-jwt` for JWT auth).
- Create a test plugin by copying the quick-test pattern below.

**Quick test pattern (creates a real plugin with a tracked CVE):**

```bash
PLUGIN=wp-content/plugins/test-cve-$(date +%s)
mkdir -p "$PLUGIN"
cat > "$PLUGIN/composer.json" << 'EOF'
{
  "name": "test/test-cve",
  "require": {
    "firebase/php-jwt": "6.5.0"
  }
}
EOF
echo "<?php\n/** Plugin Name: Test CVE */" > "$PLUGIN/test-cve.php"
echo "Created $PLUGIN"
```

---

## 2. Source Code Scanner

Looks for dangerous PHP patterns in plugin source files (`eval`, `$_GET`/`$_POST` usage,
hardcoded credentials, etc.).

**How to identify specific plugins right now (July 2026):**

1. Search the WordPress.org plugin repo for patterns:
   - `move_uploaded_file` + `$_FILES` → raw file-upload handlers (e.g., "Any Where Elementor", "WP File Upload" genre plugins).
   - `extract($_GET)` or `extract($_POST)` → legacy admin plugins.
   - `eval(base64_decode(` → obfuscated/malware-style plugins (avoid these; instead look for `wp_remote_post` + eval patterns in older admin helper plugins).
   - Hardcoded DB creds or API keys: grep plugin PHP files for `'password'`/`'secret'` string literals outside of constants.

2. Check the plugin SVN for a specific candidate:
   ```bash
   # Example: check if a plugin has dangerous patterns
   svn checkout https://plugins.svn.wordpress.org/plugin-name/trunk /tmp/plugin-name
   grep -rn "extract(\$_" /tmp/plugin-name/
   grep -rn "eval(" /tmp/plugin-name/
   ```

3. Known plugin categories to inspect:
   - **Legacy admin tools** (plugins last updated > 2 years ago): more likely to have `$_GET` direct usage.
   - **CSV/import-export plugins**: frequently use `move_uploaded_file` + `fopen` with user-supplied paths.
   - **Custom login / 2FA plugins**: often contain `$_POST` direct value checks without sanitization.

**Verification:** After scan, check source scan detail shows `[HIGH]` or `[CRITICAL]` for the target file.

---

## 3. AST Scanner

Parses PHP AST for vulnerable code patterns (user-controlled SQL, output without escaping,
direct `$_GET` to functions).

**How to identify specific plugins right now (July 2026):**

1. Find plugins with raw SQL patterns:
   ```bash
   # Search WordPress.org SVN for missing prepare()
   svn checkout https://plugins.svn.wordpress.org/plugin-name/trunk /tmp/plugin-name
   grep -rn "\$wpdb->query" /tmp/plugin-name/ | grep -v "prepare("
   ```

2. Find shortcode output without escaping:
   ```bash
   grep -rn "add_shortcode" -A 5 /tmp/plugin-name/ | grep -E "echo|print" | grep -v "esc_html\|esc_attr\|wp_kses"
   ```

3. Find dynamic includes from user input:
   ```bash
   grep -rn "include\|require" /tmp/plugin-name/ | grep -E "\$_GET\|\$_POST"
   ```

4. Find `eval`/`assert` built from options or request data:
   ```bash
   grep -rn "eval(\|assert(" /tmp/plugin-name/ | grep -E "\$_POST\|\$options\|get_option"
   ```

**High-yield plugin categories (July 2026):**
- **TablePress** (or similar table plugins): often build SQL from shortcode attributes without `prepare()`.
- **Import-export plugins**: `include` files by `$_GET` page param.
- **Form builder plugins**: `eval` of stored template strings.

**Verification:** Check `ast_scan_detail` in the log shows file paths and line numbers.

---

## 4. JS Library Scanner

Detects `wp_enqueue_script` / `wp_register_script` calls, resolves bundled JS files,
and matches known vulnerable libraries.

**How to identify specific plugins right now (July 2026):**

1. **Use the built-in test fixture** (fastest):
   - `tests/_fixtures/plugins/js-enqueue-test/` — contains jQuery, lodash, React, Vue, and relative-path fixtures. Run `WPIDS_RUN_INTEGRATION_TESTS=1 vendor/bin/phpunit tests/JsScannerTest.php`.

2. **Find real plugins that enqueue vulnerable jQuery or other libs:**
   ```bash
   # Install a plugin and check what it enqueues
   svn checkout https://plugins.svn.wordpress.org/plugin-name/trunk /tmp/plugin-name
   grep -rn "wp_enqueue_script\|wp_register_script" /tmp/plugin-name/
   ```
   - Look for version arguments: `wp_enqueue_script('jquery', ..., ..., '2.2.4')` — jQuery ≤ 3.6.0 has known CVEs.
   - Look for `plugins_url('.js', __FILE__)` local files with version comments in headers.

3. **Plugins with CDN JS (React, Vue, Angular):**
   - Search SVN trunk for `cdn.jsdelivr.net`, `cdnjs.cloudflare.com`, `unpkg.com` inside `wp_enqueue_script` calls.
   - Example pattern: `wp_enqueue_script( 'react', 'https://cdn.jsdelivr.net/npm/react@16/umd/react.production.min.js', ... )`

4. **High-yield real plugins (July 2026):**
   - **Classic Editor** and **Classic Widgets** ship old jQuery.
   - **Elementor** bundles React and lodash.
   - **WooCommerce** enqueues jQuery, selectWoo, and other JS libs.
   - **Jetpack** bundles React, jQuery, and other libraries.

**Verification:** Check `js_scan_detail` shows libraries with versions, or run
`WPIDS_RUN_INTEGRATION_TESTS=1 vendor/bin/phpunit tests/JsScannerTest.php`.

---

## 5. Patch Velocity

Requires OSV entries with both `published` and `fixed` fields for the package version.

**How to identify specific plugins right now (July 2026):**

1. **Pick the package first, then find a WordPress plugin bundling it:**
   - Go to `https://osv.dev/list?ecosystem=Packagist` and search for `firebase/php-jwt`.
   - Open the advisory (e.g., `GHSA-2x45-7fc3-mxwq`); confirm it has both `published` and `fixed` events.
   - Fixed version is `7.0.0`; any installed version lower than that is eligible for patch velocity.

2. **Search WordPress.org plugins that actually ship `vendor/firebase/php-jwt`:**
   ```bash
   # Download a candidate plugin's zip and inspect vendor
   curl -L -o /tmp/candidate.zip "https://downloads.wordpress.org/plugin/plugin-slug.latest-stable.zip"
   unzip -l /tmp/candidate.zip | grep "vendor/firebase/php-jwt"
   ```
   - Premium plugins (e.g., JWT auth helpers, API plugins) are most likely to include this.
   - If the vendor tree is clean-packed, check `composer.json` inside the plugin's zip: `unzip -p /tmp/candidate.zip "plugin-slug/composer.json"`.

3. **Fallback: create a test plugin manually (guaranteed fixture):**
   - Use the `test-cve-<timestamp>` plugin from Section 1 above, but pin to an eligible version:
   ```bash
   cat > wp-content/plugins/test-velocity/composer.json << 'EOF'
   {
     "require": {
       "firebase/php-jwt": "6.11.0"
     }
   }
   EOF
   ```
   - Version `6.11.0` is the last affected version (`fixed: 7.0.0` in `GHSA-2x45-7fc3-mxwq`, published 2025-07-31).

4. **Alternative packages with strong OSV data:**
   - `guzzlehttp/guzzle` ≤ 6.5.5 — multiple advisories with clear `published` and `fixed`.
   - `symfony/*` packages — high advisory volume, OSV consistently returns timestamps.

**Verification:** After scan, check `--- PATCH VELOCITY ---` shows `Eligible > 0`,
`Plugins > 0`, and `CVE Analyzed > 0`. The velocity badge in the table should show
`≤ 5h`, `~X days`, or `~X days — consider replacing` instead of `—`.

---

## 6. Full Integration Test Against Live OSV

Run the env-gated integration test to confirm the parser handles real OSV responses:

```bash
WPIDS_RUN_INTEGRATION_TESTS=1 vendor/bin/phpunit tests/CveClientIntegrationTest.php
```

This queries `guzzlehttp/guzzle@6.5.5` against `api.osv.dev` and asserts that
`cve_published`, `fixed_version`, and all other fields are populated.

**To manually verify the advisory exists right now:**

1. Visit `https://osv.dev/list?ecosystem=Packagist&q=guzzlehttp%2Fguzzle`
2. Filter results to 2025–2026.
3. Open an advisory with multiple `fixed` events — confirm `published` and `fixed` fields are both populated.
4. Run the integration test above; it asserts the exact same structure against live OSV.

---

## 7. Verifying Debug Output

When troubleshooting zero-patch-velocity or zero-CVE scans, inspect the admin log:

1. `--- PACKAGES ---` — confirms what was sent to OSV
2. `--- OSV.dev REQUEST BODY ---` — confirms query payload
3. `--- OSV.dev VULNERABILITIES BY PACKAGE ---` — shows parsed results per package
4. `--- OSV.dev RAW RESPONSE ---` — full OSV JSON (added 2026-07-04)
5. `--- PATCH VELOCITY ---` — shows eligible, skipped reasons, plugins, cves_analyzed
6. `--- CLASSIFICATION ---` — shows per-patch `pub=DATE` and `fix=VERSION`

**Step-by-step debug for zero CVE hits:**

```bash
# 1. Run the scan, wait for it to finish, then check the log once.
#    Do NOT tail -F in a tight loop or watch with sub-second polling.
SCAN_COMPLETE=0
while [ "$SCAN_COMPLETE" -eq 0 ]; do
  if grep -q "Scan complete" wp-content/debug.log 2>/dev/null; then
    SCAN_COMPLETE=1
  fi
  sleep 5
done

# 2. Check exactly which packages were discovered
grep -A 20 "PACKAGES" wp-content/debug.log | tail

# 3. Check the raw OSV response body
grep -A 50 "OSV.dev RAW RESPONSE" wp-content/debug.log | head -80

# 4. If OSV Results = 0 but you expect matches:
#    Confirm the package was actually in composer.json / vendor/composer/installed.json
cat wp-content/plugins/test-cve/composer.json
cat wp-content/plugins/test-cve/vendor/composer/installed.json | grep -A 5 "firebase"

# 5. If OSV Results > 0 but Eligible = 0:
#    Check CLASSIFICATION for missing published or fixed events
grep -A 30 "CLASSIFICATION" wp-content/debug.log
```

> **Lightweight note**: The loop above uses `sleep 5` and exits after a single match.
> Do not replace it with a sub-second watcher, `inotifywait` on the log, or a
> `while true; do ...; done` with no delay. This file is re-read by the scanner
> during operations; aggressive polling can affect performance on shared hosts.

If `OSV Results = 0` and raw response shows empty arrays, OSV has no advisories for
those package versions. If `OSV Results > 0` but `Eligible = 0`, inspect the raw
response: advisories exist but lack `published` or `fixed` events for the queried
versions.

---

## 8. Finding Plugins with Active CVEs Right Now

For July 2026, use these specific sources and concrete steps:

1. **WPScan Vulnerability Database:**
   - Visit `https://wpscan.com/plugins`
   - Filter by date range (e.g., 2026-06 to 2026-07).
   - Each entry shows plugin slug, affected versions, and a link to the GitHub advisory. Copy the **plugin slug** (e.g., `essential-addons-for-elementor-lite`) for SVN checkout.

2. **Wordfence Threat Intel:**
   - Visit `https://www.wordfence.com/threat-intel`
   - Filter by "Plugins".
   - Focus on plugins with recent CVEs that have a published patch version — these will surface CVE hits.

3. **Patchstack Vulnerability Database:**
   - Visit `https://patchstack.com/database`
   - Filter by plugin name; entries show vulnerable version ranges and fixed versions.
   - Plugin slugs here map 1:1 to WordPress.org plugin slugs.

4. **GitHub Advisory Database (for bundled deps):**
   - Visit `https://github.com/advisories?query=ecosystem%3APackagist`
   - Find advisories for `firebase/php-jwt`, `guzzlehttp/guzzle`, etc.
   - Note the package name and fixed version, then use the "create test plugin" approach from Section 1.

**Concrete plugin slugs to check SVN today (July 2026):**
- `woocommerce` — core plugin patches are tracked via Wordfence / GitHub advisories.
- `elementor` / `elementor-pro` — frequent DOM XSS and auth bypass CVEs.
- `essential-addons-for-elementor-lite` — active CVE history.
- `wpforms-lite` — often bundled deps with advisories.
- Any plugin using `firebase/php-jwt` < 7.0.0 — active advisory as of mid-2026.

**How to check:**
```bash
# Download and inspect composer.json for vulnerable deps
curl -L -o /tmp/plugin.zip "https://downloads.wordpress.org/plugin/plugin-slug.latest-stable.zip"
unzip -p /tmp/plugin.zip "plugin-slug/composer.json" | jq '.require'
```

---

## 9. Sources for Recent Plugin Vulnerabilities

| Source | URL | How to use |
|--------|-----|-----------|
| WPScan Vulnerability Database | `https://wpscan.com/plugins` | Filter by recent CVEs. Each entry shows plugin slug and affected versions. Click through to GitHub advisory to confirm OSV coverage. |
| Wordfence Threat Intel | `https://www.wordfence.com/threat-intel` | Filter by "Plugins". High-quality CVEs with patch versions. Note plugin slug + vulnerable version range. |
| Patchstack Vulnerability Database | `https://patchstack.com/database` | Filter by plugin. Shows vulnerable versions and fixed versions. Verify with `https://wordpress.org/plugins/<slug>/` for installation. |
| OSV.dev Packagist ecosystem | `https://osv.dev/list?ecosystem=Packagist` | 6,500+ Packagist advisories. Filter by recent date. Search for specific package names (e.g., `firebase/php-jwt`) and open advisories to see `fixed` versions. |
| GitHub Advisory Database | `https://github.com/advisories` | Query `ecosystem:Packagist` for PHP/Symfony/Guzzle CVEs. Advisory page shows exact affected ranges. |
| NVD (WordPress plugin CPEs) | `https://nvd.nist.gov/vuln/search` | CPE `cpe:2.3:a:*:wordpress-plugin:*:*:*:*:*:*:*:*:*` filtered by vendor. Less reliable for OSV coverage but useful for patch version discovery. |

**Recommended workflow for finding a new test plugin (July 2026):**
1. Pick a source (e.g., WPScan).
2. Find a plugin CVE from the past 30 days.
3. Download the plugin zip:
   ```bash
   curl -L -o /tmp/plugin.zip "https://downloads.wordpress.org/plugins/<slug>.zip"
   ```
4. Inspect plugin internals:
   ```bash
   unzip -l /tmp/plugin.zip | head     # confirm vendor/ exists
   unzip -p /tmp/plugin.zip "plugin-slug/composer.json" | jq '.'   # check deps
   grep -rn "eval(" /unzipped-dir/   # source/AST patterns
   grep -rn "wp_enqueue_script" /unzipped-dir/  # JS patterns
   ```
5. Install to `wp-content/plugins/` and scan.

> **Be intentional with external requests**: each `curl` to Packagist, WPScan, or
> OSV.dev is a request against a shared resource. Cache results locally, check one
> source at a time, and avoid running discovery in parallel across many plugins.
> The test fixtures (`tests/_fixtures/plugins/js-enqueue-test/` and the
> `test-cve-<timestamp>` plugin from Section 1) let you exercise all scan types
> without any external network dependence — use those first.

---

## 10. Quick Verification Checklist

After adding a test plugin or updating dependencies, run these exact checks:

- [ ] `wpids_do_discovery()` returns non-empty `--- PACKAGES ---`
- [ ] `--- OSV.dev RAW RESPONSE ---` shows non-empty `results[]`
- [ ] `--- CLASSIFICATION ---` shows at least one line with `pub=DATE` and `fix=VERSION`
- [ ] `--- PATCH VELOCITY ---` shows `Eligible > 0`, `Plugins > 0`, `CVE Analyzed > 0`
- [ ] Technical table shows velocity badge with a color (`green` / `yellow` / `red`), not `—`
- [ ] Source / AST / JS scan detail sections show findings for the target plugin

**Automated check (July 2026):**
```bash
# Run each test once. Do not use --watch, inotify, or tight cron loops.
WPIDS_RUN_INTEGRATION_TESTS=1 vendor/bin/phpunit tests/JsScannerTest.php
WPIDS_RUN_INTEGRATION_TESTS=1 vendor/bin/phpunit tests/CveClientIntegrationTest.php
```

**Interactive debug dashboard visit:**
```bash
# Run the scan once and inspect the resulting log file directly.
# Do NOT poll WordPress admin pages with headless browsers or curl loops.
WPIDS_DEBUG=1 wp admin scan > /tmp/scan-debug.txt 2>&1
grep -E "PACKAGES|OSV.dev RAW|CLASSIFICATION|PATCH VELOCITY" /tmp/scan-debug.txt
```

---

## 11. Dummy Plugins for Manual Upload

Pre-built zip files with known vulnerabilities are committed in `test-plugins/`.
These are intended for manual upload to a real WordPress instance via the admin
Plugins screen (`Plugins > Add New > Upload Plugin`). No external network calls
or SVN checkouts are required.

| Scan type(s) | Zip file | What it contains |
|---|---|---|
| **CVE / OSV** | `test-plugins/test-cve-velocity.zip` | `composer.json` requiring `firebase/php-jwt` 6.5.0; activates as "Test CVE & Patch Velocity" |
| **Source Code Scanner** | `test-plugins/test-source-scanner.zip` | PHP with `extract($_GET)`, `move_uploaded_file`, `eval($_POST['cmd'])`, and hardcoded creds |
| **AST Scanner** | `test-plugins/test-ast-scanner.zip` | PHP with `$wpdb->query` without `prepare()`, unescaped shortcode echo, dynamic `include`, AJAX without nonce |
| **JS Library Scanner** | `test-plugins/test-js-scanner.zip` | Enqueues jQuery 3.6.0, lodash 4.17.21, React 18.2.0, Vue 3.3.4 |

> **Patch Velocity caveat**: Patch velocity cannot be tested with a dummy plugin.
> The code in `free/includes/patch-velocity.php:207-292` needs a real plugin
> slug so it can look up version timestamps from either:
> - the WordPress.org plugin API (`fetch_plugin_versions`), or
> - GitHub releases (`try_github_release_timestamp` via `PluginURI`).
>
> A dummy plugin with a randomized slug has no version history on WordPress.org
> and no GitHub releases, so `calculate_patch_time()` returns `null` for every
> CVE and the badge stays gray. Use a real official plugin (e.g. `woocommerce`,
> `wordpress-seo`, `akismet`) to exercise patch velocity end-to-end. The
> `test-cve-velocity.zip` dummy still exercises CVE/OSV discovery and the
> eligibility gate, but not the timestamp resolution or badge math.

**How to use:**

1. Unzip any archive locally to inspect it before upload:
   ```bash
   unzip -l test-plugins/test-cve-velocity.zip
   ```
2. In the WordPress admin UI, go to `Plugins > Add New > Upload Plugin`.
3. Select the zip and click **Install Now**, then **Activate**.
4. Run the scanner.
5. After verification, delete the test plugin from `Plugins > Installed Plugins`.

**Lightweight note:** Uploading and activating a local zip only touches this
WordPress instance. It does not make external network requests. Run the scan
once, inspect the result, then deactivate and delete the plugin.
