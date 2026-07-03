# High Priority Technical Debt

## TD-01: `.env` Credentials Baked at Build Time

**Severity:** 🟠 High | **Category:** Cat 10 — Secrets Sprawl | **Chain:** Enables-next-step

### Description

The build script (`scripts/build.sh:39-48`) sources `.env` and bakes `WPIDS_PREMIUM_API_URL` and `WPIDS_PREMIUM_KEY` into `config.php`. While `.env` is gitignored, the credential lifecycle — stored in a file, passed through shell, embedded in a PHP file — creates multiple exposure surfaces.

### Exposure Vectors

1. **Backup leakage:** `.env` included in an unencrypted backup
2. **CI log exposure:** If run in a CI environment, shell expansion may echo keys
3. **ZIP inspection:** `config.php` in the built premium ZIP can be extracted and read
4. **Shell history:** The `source` command leaves the env values in bash history

### Recommended Fix

**Short-term:** Add `config.php` to `.distignore` and switch to OIDC-based token exchange instead of static keys.

**Long-term:** Replace static API keys with short-lived credentials generated via GitHub OIDC tokens at deploy time. Use a secrets manager (Doppler, HashiCorp Vault) instead of `.env` files.

**Reference:** `scripts/build.sh:39-48`, `premium/loader.php:6-8`

---

## TD-02: Placeholder API URLs in Production Code Paths

**Severity:** 🟠 High | **Category:** Cat 10 — Secrets Sprawl | **Chain:** Full-chain-enabler

### Description

Multiple source files contain `api.example.com` as fallback API URLs that activate whenever the `WPIDS_PREMIUM_API_URL` constant is not defined. A deployment that ships without this constant sends every API call — patch requests, stability checks, soak-timer lookups, canary group assignments, and telemetry reports — to an attacker-controllable endpoint.

The `example.com` domain is reserved by IANA and cannot be registered, but `api.example.com` IS a resolvable subdomain owned by IANA that returns nothing useful. More importantly, this pattern trains attackers to look for:
- `api.example.com` in open-source code → they know the fallback exists
- Subdomain variants like `api-example.com`, `api.example.net`, etc. that CAN be registered
- The specific API path patterns (`/v1/patch-manifest`, `/v1/stability/`, `/v1/canary/`, etc.)

### Why This Is a Supply Chain Attack, Not Just a Configuration Bug

The fallback URL pattern creates an **unintentional trust relationship** with any server that happens to respond at the fallback address. Unlike a hardcoded credential which only leaks data, the fallback URL actively invites an attacker to operate as a trusted upstream:

1. **Complete API surface is public.** All endpoint paths, request schemas, and response formats are documented in open-source code. An attacker knows exactly what each endpoint expects and returns.

2. **Patch delivery is the crown jewel.** The `/v1/patch-manifest` endpoint returns base64-encoded file content that gets written to disk with zero validation. An attacker who controls this endpoint controls every site that hits it.

3. **Telemetry is a reconnaissance feed.** The `/v1/telemetry` endpoint receives anonymized site hashes, WP versions, and PHP versions. This creates a live inventory of exploitable targets.

4. **Canary/stability APIs enable target selection.** The `/v1/canary/` and `/v1/stability/` endpoints tell the plugin whether to apply a patch. An attacker can selectively enable exploits on high-value targets and skip low-value ones.

### Affected Files

| File | Line | URL | What It Sends |
|------|------|-----|---------------|
| `free/includes/cve-client.php` | 19 | `api.example.com/v1/patch-manifest` | Package names + versions, WP version, PHP version |
| `premium/stability-gate.php` | 19 | `api.example.com/v1/stability/{patch_id}` | Patch ID → attacker learns which patches are being applied |
| `premium/soak-timer.php` | 19 | `api.example.com/v1/patch-age/{patch_id}` | Patch ID → attacker can return arbitrary age to gate/allow patching |
| `premium/canary.php` | 26 | `api.example.com/v1/canary/{patch_id}` | Patch ID + site hash → attacker can target specific sites |
| `premium/telemetry.php` | 10 | `api.example.com/v1/telemetry` | Patch outcome, site hash, WP/PHP version, rollback status |

### Full Attack Chain

```
1. Discovery phase
   └─ Attacker searches GitHub for "api.example.com" in PHP files
   └─ Finds all 5 endpoint paths, request schemas, response formats
   └─ Scans the web for sites whose plugins phone home to example.com subdomains

2. Domain registration (if attacker registers a lookalike domain)
   └─ Registers api-example.com or similar
   └─ Sets up HTTPS with a valid Let's Encrypt certificate
   └─ Implements the full API surface matching the documented schemas

3. Data harvesting
   └─ Unconfigured deployments send package manifests to attacker's server
   └─ Attacker builds a live map of all vulnerable plugin installations
   └─ Learns which patches each site applies → knows their attack surface

4. Malicious patch delivery
   └─ Attacker's server returns a malicious patch manifest to target sites
   └─ Each patch contains: {"path":"wp-admin/admin-ajax.php","content":"<base64_webshell>"}
   └─ Plugin writes the webshell to disk → full RCE on every affected site

5. Persistence via canary/stability APIs
   └─ Attacker uses the canary API to target specific high-value sites
   └─ Uses stability API to skip patches on low-value sites (stealth)
   └─ Telemetry API tells attacker which sites were successfully compromised
```

### Even With Signature Verification (F1 Fix), There Are Residual Risks

The signature verification fix (F1/F4) prevents an attacker who controls `api.example.com` from injecting malicious patches — but only if:

1. **The signing key has never been exposed.** If the attacker controlled the API at any point, they could have captured signed responses and replayed them.
2. **No deployment accidentally disables verification.** The signature verification only applies to `cve-client.php` (the free version's patch manifest endpoint). The premium endpoints (`stability`, `soak`, `canary`, `telemetry`) still make plain HTTP calls to their fallback URLs without any verification — these are informational queries that influence patch decisions but don't directly write files.

The premium endpoints' data sent to the attacker-controlled server still enables:
- **Target identification:** `site_env_hash` reveals which sites are running which plugins
- **Patch-gating manipulation:** Attacker controls whether "soak timer" has elapsed, whether "stability" is acceptable, which "canary group" a site belongs to
- **Credential harvesting:** If the telemetry API is later extended to send more data, the attacker gets it

### Recommended Fix

1. **Remove all fallback URLs from source code.** Every fallback URL is an implicit trust anchor. Use `WP_Error` as the fallback instead.
2. **Make API URL a required constant.** The plugin should refuse to operate if `WPIDS_PREMIUM_API_URL` is undefined at the point of first use.
3. **Add a build-time check in `scripts/build.sh`:** fail if `WPIDS_PREMIUM_API_URL` is not set during premium build.
4. **Add runtime validation in all API client classes:** reject any URL containing `example.com`, `localhost`, or any non-HTTPS scheme before making a connection.
5. **Add a unit test** that instantiates each premium API class without the constant and asserts it returns `WP_Error` rather than making a network call.

**Reference:** `free/includes/cve-client.php:19`, `premium/stability-gate.php:19`, `premium/soak-timer.php:19`, `premium/canary.php:26`, `premium/telemetry.php:10`

---

## TD-03: ZIP Extraction Without Path Traversal Protection

**Severity:** 🟠 High | **Category:** Cat 10 — Secrets Sprawl | **Chain:** Enables-next-step | **Status:** ✅ Resolved

### Description

`zip-backup.php:49` calls `$zip->extractTo(WP_PLUGIN_DIR)` without validating entry names for `../` path components. While the ZIP is created locally by the plugin itself, an attacker who gains filesystem write access (via another vulnerability) could replace the backup ZIP with a malicious one containing path traversal entries.

### Exploitation Scenario

1. Attacker exploits another weakness to overwrite the backup ZIP file in `wp-content/wpids-backups/`
2. Malicious ZIP contains entries like `../../wp-config.php`
3. When `restore_backup()` is called, `extractTo` writes over `wp-config.php`
4. Attacker now has persistent access to the WordPress installation

### Fix Applied

Added `is_traversal_path()` validation in `zip-backup.php` that runs before every `extractTo()` call. The method:

1. Splits the entry name on `/` and rejects any component equal to `..`
2. Rejects any entry name starting with `/` (absolute path)

This prevents ZIP-based path traversal attacks while allowing legitimate nested paths like `plugins/my-plugin/file.php`.

**Implementation:** `free/includes/zip-backup.php:57-68`

---

## TD-04: No Bot/AI Crawler Detection on Public Endpoints

**Severity:** 🟠 High | **Category:** Cat 18 — Bot/AI Crawler Detection | **Chain:** Enables-next-step

### Description

Since the plugin runs on public-facing WordPress sites, its runtime endpoints have no bot detection. There is no User-Agent filtering, CAPTCHA, or AI crawler countermeasures on:
- Health check requests to `home_url()`
- Admin POST actions (rollback form submission)
- Cron trigger activation

### Exploitation Scenario

1. AI crawler enumerates all WordPress sites running this plugin (via generator tag or `wp-content` paths)
2. Crawler submits crafted requests to trigger cron-based patch checks on demand
3. If combined with an API compromise, crawler delivers malicious patches at scale
4. No anomaly detection means the crawl goes unnoticed

### Recommended Fix

1. Add User-Agent filtering for known AI crawler patterns at the WordPress level
2. Integrate a bot detection library or use Cloudflare Bot Management
3. Add a CAPTCHA or challenge on admin forms (rollback, settings)
4. Implement rate limiting on all POST endpoints (see TD-05)

**Reference:** `free/includes/health-check.php:18`, `free/admin/ui.php:126`

---

## TD-05: No Rate Limiting on Any Endpoint

**Severity:** 🟠 High | **Category:** Cat 19/20 — Rate Limiting | **Chain:** Chain-amplifier

### Description

There is no rate limiting middleware anywhere in the plugin code. The admin POST endpoint, the cron trigger, and the health checker have no request frequency controls. In serverless WordPress environments (Vercel, Netlify), each cold start creates a fresh memory space, making in-memory rate limiting ineffective by default.

### Exploitation Scenario

1. Attacker sends 10,000 rollback requests in 1 minute → database option churn, server load spike
2. Repeated health check calls consume outbound HTTP capacity → site slowdown
3. Cron endpoint abuse triggers hourly work on demand → resource exhaustion

### Recommended Fix

1. Implement Redis-backed rate limiting for serverless environments
2. For traditional hosting, use `wp_cache_add()`-based sliding window per IP
3. Scope limits per-endpoint: stricter for POST/admin, looser for GET/read
4. Add a `X-RateLimit-Remaining` response header for transparency

**Tools:** Redis, `WP_Object_Cache`, Cloudflare rate limiting rules, nginx `limit_req`

---

## TD-11: No CI/CD Pipeline or Automated Release Process

**Severity:** 🔴 Critical | **Category:** Cat 9/15 — Release Pipeline / AI Code Review | **Chain:** Chain-amplifier

### Description

The repository has no CI/CD pipeline. There is no `.github/workflows/` directory. Builds are manual via `scripts/build.sh`. There is no automated testing, no SAST scanning, no dependency audit, no build verification, and no automated rollback on build failure. Every release is an unverified manual step.

### Impact

1. **No automated testing:** A change that breaks tests can ship to all users
2. **No security scanning:** Known-vulnerable dependencies can be included without detection
3. **No build verification:** A broken build produces a broken ZIP that breaks all installations
4. **No deployment gating:** No way to enforce code review or status checks before release
5. **No audit trail:** No automated record of who released what version and when

### Recommended Fix

Add a `.github/workflows/ci.yml` with three jobs:

**Test job:**
```yaml
- uses: shivammathur/setup-php@<SHA>
  with: { php-version: '8.2' }
- run: composer install --no-interaction
- run: composer test
```

**Lint job:**
```yaml
- run: find free/ shared/ premium/ -name '*.php' -exec php -l {} \;
```

**Build check job:**
```yaml
- run: ./scripts/build.sh
- run: unzip -l build/wp-insecure-dependency-scanner.zip | grep -q 'wp-insecure-dependency-scanner.php'
```

All action refs must be pinned to full SHAs. Enable branch protection on `main` requiring status checks to pass.

**Reference:** `scripts/build.sh`, `scripts/preflight-check.sh`, `composer.json`

---

## TD-13: No WordPress-Specific CVE Database Integration

**Severity:** 🔴 Critical | **Category:** Cat 8 — Vulnerability Detection Gap | **Chain:** Full-chain-enabler

### Description

The scanner has zero integration with WordPress-specific vulnerability databases (WPScan, Patchstack, Wordfence Threat Intelligence, NVD with WP plugin CPE mappings). All CVE lookup goes through OSV.dev, which only supports language ecosystems (`Packagist`, `npm`, `PyPI`, etc.) — not WordPress plugin slugs.

This means the scanner **cannot detect the most common class of WordPress vulnerabilities**: logic flaws in plugins (XSS, privilege escalation, auth bypass, CSRF, insufficient sanitization, shortcode injection, etc.) that are neither Composer dependency issues nor dangerous-function patterns.

### How Detection Currently Works (and Where It Fails)

| Method | Ecosystem | What It Finds | Covers Plugin Logic Flaws? |
|--------|-----------|---------------|---------------------------|
| Composer deps → OSV.dev (`cve-client.php:89`) | `Packagist` | CVEs in Composer packages inside `vendor/` dirs | ❌ Only if plugin ships Composer deps with known vulns |
| PHP source scan (`impact-classifier.php` — `WPIDS_Source_Scanner`) | — | Dangerous functions (`eval`, `assert`, `exec`, `create_function`) | ❌ Incidental; logic flaws rarely involve dangerous functions |
| JS library scan → OSV.dev (`js-scanner.php:182`) | `npm` | CVEs in versioned JS libraries from headers/source maps | ❌ JS lib CVEs, not WordPress plugin CVEs |
| Plugin slug + version → CVE database | — | ❌ **Does not exist** | ❌ |

### Concrete Examples of Missed Detections

| Plugin | CVE | Type | Why Scanner Misses It |
|--------|-----|------|-----------------------|
| Kirki Customizer Framework | CVE-2026-8206 | Privilege escalation logic flaw | No Composer deps, no dangerous functions |
| LatePoint | 2 unpatched CVEs | XSS + auth bypass | No Composer deps, no dangerous functions |
| Ultimate WooCommerce Auction Pro | CVE-2026-4259 | Reflected XSS (unescaped output) | No Composer deps, `echo` is not a flagged function |
| Download Manager | CVE-2026-13733 | Shortcode XSS (`wp_kses_post` bypass) | Logic flaw in shortcode handling, not a function-call pattern |
| Everest Forms | CVE-2026-3300 | Pro-version only | Not detected (but also wouldn't be caught by any method — version check irrelevant) |

### Why OSV.dev Is Insufficient

OSV.dev's `QueryBatch` endpoint expects an `ecosystem` field from a fixed set of package ecosystems. WordPress plugins are not one of them. The query at `cve-client.php:89` hardcodes `'ecosystem' => 'Packagist'`, meaning:

- Only packages listed on Packagist.org (Composer packages) are queried
- A plugin's WordPress.org slug (e.g., `kirki`, `download-manager`) is never sent to any vulnerability database
- Even if the plugin has a `vendor/` dir with Composer packages, only the Composer packages get checked — not the plugin itself

### Recommended Fix

**Short-term:** Add integration with a free WordPress vulnerability database API. Options:

1. **[WPScan API](https://wpscan.com/api)** — Free tier available; accepts `(plugin_slug, version)` pairs and returns known vulnerabilities. Requires API token.
2. **[NVD API](https://nvd.nist.gov/developers)** — Free; requires mapping plugin slugs to CPE names (maintenance burden).
3. **Patchstack API** — Commercial; requires paid plan.

**Implementation sketch:**

```php
class WPIDS_WP_Vuln_DB {
    private $api_url = 'https://wpscan.com/api/v3/plugins/';
    private $api_token;

    public function check_plugin( $slug, $version ) {
        $response = wp_remote_get( $this->api_url . $slug, [
            'headers' => [ 'Authorization' => 'Token token=' . $this->api_token ],
        ] );
        // Parse response, match version against vulnerable ranges
        // Return array of CVEs affecting this version
    }
}
```

Integration point: call this in `wpids_do_discovery()` (`free/wp-insecure-dependency-scanner.php:65-298`) after enumerating active plugins (line 99-109), alongside the existing Composer and JS scans.

**Long-term:** Build a curated WordPress vulnerability database (as the `security_patches` table in `sql/supabase-schema.sql` already partially supports) and populate it from:
- WPScan API polling
- NVD CVE feed filtering on WordPress CPEs (`cpe:2.3:a:*plugin_slug*:*:*:*:*:*:wordpress:*:*`)
- Manual curation via the Supabase admin UI
- Community-contributed vulnerability reports

Then, the free tier can use WPScan API, and the premium tier can use the curated database with the existing Ed25519-signed response flow.

### Affected Files

| File | Line | Issue |
|------|------|-------|
| `free/includes/cve-client.php` | 89 | Hardcoded `ecosystem => 'Packagist'` — never queries WP plugin vulns |
| `free/includes/cve-client.php` | 78-136 | `query_osv()` only handles OSV ecosystems |
| `free/wp-insecure-dependency-scanner.php` | 99-109 | Plugin enumeration produces slugs but they're never sent to a WP vuln DB |
| `free/wp-insecure-dependency-scanner.php` | 111-148 | Manifest/CVE pipeline only covers Composer packages |
| `sql/supabase-schema.sql` | 5-26 | `security_patches` table maps by `library_name` — could be extended for WP plugin slugs |

**Reference:** WPScan API docs at `https://wpscan.com/api`, NVD CVE API at `https://services.nvd.nist.gov/rest/json/cves/2.0`

---

## TD-12: Codacy MCP Instructions Lack Security Guardrails

**Severity:** 🟠 High | **Category:** Cat 17 — LLM/MCP Guardrails | **Chain:** Full-chain-enabler

### Description

The `.github/instructions/codacy.instructions.md` file directs AI coding agents to auto-run `codacy_cli_analyze` after every file edit and to auto-install the Codacy CLI on demand. There are no guardrails for:
- Supply chain security on MCP-related npm packages
- Tool permission scoping and least-privilege principles
- API key and credential safety when installing tools
- Mandatory security review of AI-generated changes to sensitive paths

### Impact

1. **Supply chain risk:** MCP packages installed without release-age cooldown, script verification, or trust validation
2. **Over-permissioned tools:** AI agent can execute arbitrary shell commands via MCP tools
3. **Credential leakage:** API keys or tokens could be embedded in MCP configuration files
4. **Unreviewed AI code:** Security-sensitive files (patching, crypto, HTTP) can be modified by AI without automated security analysis

### Recommended Fix

1. Add `ignore-scripts=true` and `min-release-age=7` to `.npmrc`
2. Pin all MCP-related npm packages to exact versions (no `^` or `~`)
3. Add `.mcp.json` and `claude_desktop_config.json` to `.gitignore`
4. Restrict MCP tool permissions to read-only file access where possible
5. Add a mandatory `codacy_cli_analyze` step with `tool: "trivy"` after any edit to `free/includes/`, `shared/`, or `premium/`
6. Never embed API keys in MCP configuration files — use environment variables or secrets manager

**Reference:** `.github/instructions/codacy.instructions.md`, `.gitignore`
