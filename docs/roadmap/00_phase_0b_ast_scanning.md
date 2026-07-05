---
# Phase 0b: AST-Based Vulnerability Scanning for WordPress Plugins
> **MVP Priority:** High
> **Depends on:** Phase 0 (completed)
> **Renumbered:** Original Phase 0b (business impact) → 0c
>
> Adds AST-level taint analysis to detect WordPress plugin vulnerabilities that
> current CVE-based + grep-based scanning cannot find: XSS, SQLi, CSRF, privilege
> escalation, auth bypass, and insufficient sanitization.
>
 > Also adds plugin patch velocity tracking (carried over from the original Phase 0
 > scope, never implemented): color-codes installed plugins by how quickly their
 > vendor releases security patches, so site owners can identify supply-chain risks
 > independent of any active CVE. For the detailed API-service architecture, see
 > Phase 12 (`12_patch_velocity_api.md`).
---

## Status: **Not Started**

### Motivation

The current scanner has three detection methods, each with a blind spot:

| Method | What It Finds | Misses |
|--------|---------------|--------|
| Composer deps → OSV.dev (`Packagist`) | CVEs in Composer packages | Plugin logic flaws (no `vendor/` dir) |
| PHP source grep (`WPIDS_Source_Scanner`) | Dangerous functions (`eval`, `assert`, `exec`) | Logic flaws without dangerous functions |
| JS scanner → OSV.dev (`npm`) | CVEs in bundled JS libraries | WordPress plugin CVEs |

Every plugin tested (Kirki, LatePoint, Ultimate WooCommerce Auction Pro, Download Manager, Everest Forms) contained logic-flaw vulnerabilities — XSS, privilege escalation, auth bypass — that **none** of these methods detect. These are not CVE-database misses; they are zero-day or unlisted vulnerabilities that only source-code analysis can find.

AST-based taint analysis closes this gap by asking a different question: not *"has this plugin slug been reported as vulnerable?"* but *"does untrusted user input reach a dangerous sink without sanitization?"*

### What AST Taint Analysis Detects

| Vulnerability Class | How It Works | Examples Covered |
|---------------------|--------------|------------------|
| **XSS (reflected & stored)** | Taint: `$_GET`/`$_POST` → `echo`/`printf`/`_e()` without `esc_html()`/`esc_attr()`/`wp_kses()` | Ultimate WooCommerce Auction Pro CVE-2026-4259, LatePoint XSS, Download Manager CVE-2026-13733 |
| **SQL injection** | Taint → `$wpdb->query()`/`->get_results()` without `$wpdb->prepare()` | Common in custom `$wpdb` queries |
| **CSRF / missing nonce** | `pattern-not-inside: wp_verify_nonce()` on POST/AJAX handlers | Most WordPress AJAX CVEs |
| **Privilege escalation** | AJAX handlers (`wp_ajax_*`) + REST routes missing `current_user_can()` | Kirki CVE-2026-8206 |
| **Auth bypass** | `nopriv_` AJAX callbacks performing sensitive operations without `is_user_logged_in()` | LatePoint auth bypass |
| **IDOR** | Tainted parameter controlling resource ID without capability check on read/delete | File deletion, user data access |
| **Dynamic RCE** | Request-controlled callable/method/class names: `$fn()`, `new $c()`, `$o->$m()` | Less common but critical when present |

### Tool Options

| Tool | Language | WordPress-Aware? | Integration | False Positives |
|------|----------|-----------------|-------------|-----------------|
| **[wp-taint-scan](https://github.com/dimasma0305/wp-taint-scan)** | Go | ✅ Yes — capability tiers, nonce≠authz, REST/AJAX entrypoints, severity ranking by access tier | CLI → JSON, no PHP runtime needed | Low (WordPress-specific sanitizer model) |
| **[Semgrep](https://semgrep.dev)** + [community WP rules](https://github.com/giga-b/wordpress-semgrep-rules) | OCaml (Python CLI) | ⚠️ Partial — needs custom rulesets; taint mode available; inter-procedural with `--pro-intrafile` | CLI → SARIF/JSON; can run as subprocess | Medium (generic PHP rules without WP context are noisy) |
| **[PluginHunter](https://github.com/l3tchupkt/PluginHunter)** | Python (tree-sitter) | ⚠️ Partial — 48 rules, AST + taint, WordPress hook analysis | CLI → JSON/HTML | Medium |
| **[nikic/PHP-Parser](https://github.com/nikic/PHP-Parser)** (custom) | PHP | ✅ Full control — can build exactly what the scanner needs | In-process PHP library | Configurable (own sanitizer model) |
| **[phptaint](https://crates.io/crates/phptaint)** | Rust | ✅ WordPress preset included | Rust library or CLI | Low |

**Recommended approach:** Use Semgrep as the first integration (widest ecosystem, easiest to wire up) and consider migrating to wp-taint-scan or a custom nikic/PHP-Parser-based analyzer for deeper WordPress awareness in a later iteration.

### Integration into the Existing Pipeline

The current discovery flow in `wpids_do_discovery()` (`free/wp-insecure-dependency-scanner.php:65-298`):

```
Enumerate plugins → Composer manifest → CVE client → Impact classifier
                                                         ↓
                                             Source scanner (grep)
                                                         ↓
                                               JS scanner → OSV.dev
```

Phase 0b replaces the grep-based `WPIDS_Source_Scanner` with an AST-based analyzer:

```
Enumerate plugins ──→ Composer manifest → CVE client → Impact classifier
         │                                              ↓
         ├─→ AST taint analyzer (new) ──→ findings     ↓
         │                                              ↓
         └─→ JS scanner → OSV.dev ──────→ findings     ↓
                                                       ↓
                                        Merge all findings → Store → Admin UI
```

Key design decisions:

1. **File-level parallelism.** Scan each plugin's source files independently. Batch results.
2. **Severity ranking.** Inherit the access-tier model: unauthenticated-reachable → critical, low-priv → high, nonce-only → medium, capability-checked → low.
3. **Deduplication.** A CVE-reported vuln and an AST-detected vuln at the same sink should collapse into one finding (AST confirms what the DB already knows).
4. **Baseline / noise reduction.** Ship with a curated ignore-list for common false-positive patterns (admin-only self-XSS, intentional debug output behind `WP_DEBUG`, etc.).

### Detection Categories (CWE Mapping)

| Category | CWE | Source | Sink | Sanitizers |
|----------|-----|--------|------|------------|
| Reflected XSS | CWE-79 | `$_GET`, `$_POST`, `$_REQUEST` | `echo`, `print`, `printf`, `_e()`, `wp_die()` | `esc_html()`, `esc_attr()`, `esc_url()`, `esc_js()`, `wp_kses()`, `intval()` |
| Stored XSS | CWE-79 | `$_POST`, `$_FILES` | `echo`, `the_content` filter output | Same as above + `sanitize_text_field()` |
| SQL injection | CWE-89 | `$_GET`, `$_POST`, `$_REQUEST` | `$wpdb->query()`, `$wpdb->get_results()`, `$wpdb->get_var()`, `$wpdb->prepare()` format string | `$wpdb->prepare()`, `intval()`, `sanitize_key()` |
| CSRF | CWE-352 | `$_POST` (any action) | State mutation without nonce | `wp_verify_nonce()`, `check_ajax_referer()`, `check_admin_referer()` |
| Privilege escalation | CWE-269 | AJAX/REST entry | `wp_update_user()`, `update_user_meta()`, `grant_super_admin()`, `$wpdb->update()` on caps | `current_user_can()`, `user_can()` |
| Auth bypass | CWE-306 | `wp_ajax_nopriv_*` | Sensitive operation without user check | `is_user_logged_in()`, `current_user_can()` |
| IDOR | CWE-639 | `$_POST['id']`, `$_GET['post_id']` | `wp_delete_post()`, `get_post()`, `$wpdb->delete()` | `current_user_can()`, `wp_verify_nonce()` with capability |
| RCE (dynamic dispatch) | CWE-94 | `$_GET`, `$_POST` | Variable functions `$fn()`, `new $class()`, `$obj->$method()` | Whitelist validation, `in_array()` |
| File inclusion | CWE-98 | `$_GET`, `$_POST`, `$_FILES` | `include()`, `require()`, `file_get_contents()`, `fopen()` | `realpath()`, `ABSPATH` check, basename validation |
| SSRF | CWE-918 | `$_GET['url']`, `$_POST['url']` | `wp_remote_get()`, `curl_exec()`, `file_get_contents()` with URL | `wp_http_validate_url()`, `esc_url_raw()` |

### Implementation Plan

#### Step 1: Tool evaluation & selection (3-5 days)

- Benchmark Semgrep vs wp-taint-scan vs custom PHP-Parser on the 5 test plugins (Kirki, LatePoint, UAWP Auction Pro, Download Manager, Everest Forms)
- Measure: detection rate, false positives, scan time per plugin, memory usage
- Select the primary tool

#### Step 2: Integrate analyzer as a subprocess (5-7 days)

- Create `free/includes/ast-scanner.php` with class `WPIDS_AST_Scanner`
- Accept a plugin directory path; invoke the external tool; parse its JSON/SARIF output
- Map findings to the internal finding format (same structure as CVE findings)
- Handle timeouts, missing tool errors, and malformed output gracefully

```php
class WPIDS_AST_Scanner {
    private $tool_path;      // Path to semgrep / wp-taint-scan binary
    private $rules_path;     // Path to WordPress-specific rules

    public function scan_plugin( string $plugin_dir, string $plugin_slug ): array {
        // 1. Check tool availability
        // 2. Build CLI command with plugin dir + rules
        // 3. Execute with timeout (60s per plugin)
        // 4. Parse JSON/SARIF output
        // 5. Map to internal finding format:
        //    { type, category, cwe, severity, file, line, source, sink, description }
        // 6. Post-process: filter known FPs, apply access-tier severity
        // 7. Return findings array
    }
}
```

#### Step 3: Wire into `wpids_do_discovery()` (1 day)

- Call `AST_Scanner::scan_plugin()` for each active plugin (alongside existing Composer + JS scans)
- Merge findings with CVE data in the admin UI
- Add AST-specific section to the report: "Vulnerable Code Patterns"

#### Step 4: Build Wordpress-specific rule set (ongoing)

- Start with community rules (giga-b/wordpress-semgrep-rules, muhanLuo/wordpress-plugin-semgrep-rules)
- Iteratively tune: add WP-specific sanitizers, remove noisy patterns, add custom sinks
- Ship rules inside the plugin under `free/rules/`
- Version rules independently so updates don't require plugin releases

#### Step 5: Baseline & false-positive reduction (ongoing)

- Run against the top 100 WordPress plugins; catalog all findings
- Add an allowlist mechanism for verified false positives (user-configurable via filter)
- Track FP rate per rule in telemetry (premium)

### Free vs Premium Tier

| Feature | Free | Premium |
|---------|------|---------|
| AST scanning enabled | ✅ Yes | ✅ Yes |
| Rule set | Community rules bundled with plugin | Community + curated premium rules |
| False positive management | Manual ignore list | Auto-baseline from telemetry + one-click dismiss |
| Severity ranking | Basic (sink-based) | Access-tier-aware (unauthenticated vs low-priv vs admin) |
| Zero-day alerting | — | Email/Slack notification when AST finds a vuln without a matching CVE |
| Historical diff | — | "This code was introduced in vX.Y" — pinpoints when vuln was added |

### Competitor Analysis

**Key finding: No existing WordPress plugin does AST-level taint analysis.** Every plugin on the WordPress.org repository either matches plugin slugs against a CVE database or uses regex/pattern matching for dangerous functions. The actual AST taint engines (wp-taint-scan, Semgrep, PluginHunter) are all standalone CLIs. Phase 0b would be **first-to-market** as an on-device WordPress plugin that detects zero-day vulnerabilities via source-code analysis.

#### WordPress.org Plugins (Direct Competitors)

| Plugin | Method | AST Taint? | Zero-Day? | Type | Notes |
|--------|--------|-----------|-----------|------|-------|
| **Patchstack** | CVE DB matching (SCA) + WAF virtual patching | ❌ | ❌ Known vulns only | Free + Premium | Most popular WP security plugin; huge vulnerability DB; no source code analysis |
| **WPScan (CLI)** | Black-box external fingerprinting + CVE DB | ❌ | ❌ Known vulns only | CLI (free/paid API) | Industry standard for external scanning; no on-device analysis |
| **Sajjetti – AI Audit** | Pattern matching + optional AI (LLM) | ❌ Regex | ⚠️ LLM may find novel issues | Freemium (€10-75/mo) | Uses regex patterns, not AST; subscription cost for AI limits adoption; 0 community reviews |
| **PreFlight Scanner** | Regex patterns for dangerous functions, collisions, obfuscation | ❌ Regex | ❌ Pattern-only | Free | Pre-install ZIP scanner; no taint tracking across function boundaries |
| **wporg-code-analysis** | PHPCS token-based sniffs | ❌ Tokenizer | ❌ Pattern-only | Open Source | WordPress.org's own review tool; minimal ruleset (designed to be quiet) |
| **10up WP-CLI Vuln Scanner** | WPScan/Patchstack/Wordfence API matching | ❌ | ❌ Known vulns only | CLI / Plugin | Just a thin API client wrapper for 3 CVE databases |

#### Standalone / SaaS Tools (Indirect Competitors)

| Tool | Method | AST Taint? | Zero-Day? | Type | Notes |
|------|--------|-----------|-----------|------|-------|
| **wp-taint-scan** | Go AST + taint engine, WordPress-aware (capability tiers, nonce≠authz) | ✅ Full | ✅ Yes | Open Source CLI | The closest technical match to Phase 0b; purpose-built for WP; ships as Go binary; has web UI for batch scanning |
| **Semgrep + WP rules** | Generic AST + taint mode with community WordPress rules | ✅ Taint mode | ✅ Yes | Open Source CLI | Largest ecosystem; needs custom rule curation; inter-procedural requires `--pro` (paid) |
| **PluginHunter** | tree-sitter AST + taint, 48 rules, WordPress-aware | ✅ Full | ✅ Yes | Open Source CLI | Promising but early; 48 rules across many categories; sanitizer detection still improving |
| **FireWP** | Proprietary SAST engine for WordPress | ✅ Proprietary | ✅ Yes | SaaS (Commercial) | Pre-CVE detection as a service; no on-device analysis; paid subscription |
| **Aegisify Audit** | SAST + DAST + AI triage, WordPress agent | ⚠️ Partial | ⚠️ Combined approach | SaaS + Agent | Broader scope (logs, config, HTTP); uses AI to triage findings |
| **sanctify-php** | Haskell-based AST analysis + auto-fix | ✅ Full | ✅ Yes | Research / Beta | Immature; Haskell runtime required; more auto-fixer than scanner |
| **CheckWP** | Signature + regex + heuristics | ❌ Regex | ❌ Pattern-only | Open Source CLI | Offline malware/backdoor scanner; no taint tracking |
| **WP-Safety.org** | Full AST taint tracker (TypeScript) across all WP.org plugins | ✅ Full | ✅ Yes | Academic / Research | Preprint stage; not a product; has the most comprehensive sanitizer model documented publicly |

#### Market Positioning

```
                    CVE DB matching only          Source code analysis (AST)
                    ─────────────────────          ─────────────────────────

On-device           Patchstack (plugin)             Phase 0b ◄── GAP
(WP plugin)         10up WP-CLI scanner
                    Sajjetti (regex, not AST)

External            WPScan CLI                      wp-taint-scan
(CLI / SaaS)        FireWP (SaaS)                   Semgrep + WP rules
                    Aegisify (SaaS)                  PluginHunter
                                                    FireWP (SaaS)
                                                    WP-Safety.org (research)
```

The top-right quadrant (on-device + AST source analysis) is **empty**. Phase 0b is the first product to occupy it.

#### Differentiation Summary

| Dimension | Phase 0b | Patchstack | wp-taint-scan | FireWP |
|-----------|----------|------------|---------------|--------|
| Runs inside WordPress | ✅ Yes | ✅ Yes | ❌ CLI only | ❌ SaaS |
| Detects zero-day vulns | ✅ Yes | ❌ No | ✅ Yes | ✅ Yes |
| WordPress-aware (cap tiers, nonce model) | ✅ Planned | N/A (CVE only) | ✅ Yes (Go) | ✅ Proprietary |
| No external API dependency | ✅ Yes | ❌ Requires API | ✅ Yes (offline) | ❌ SaaS |
| False positive management | ⚠️ Planned | N/A (CVE DB is ground truth) | ❌ CLI-only | ✅ Proprietary |
| Auto-patching integration | ✅ Phases 1-5 pipeline | ✅ WAF vPatches | ❌ No | ❌ No |
| Cost | Free (Open Source) | Freemium | Free (Open Source) | Paid SaaS |

#### Strategic Takeaway

Phase 0b's closest functional competitor is **wp-taint-scan** (same AST taint approach, same Wordpress awareness). The key difference: wp-taint-scan is a standalone Go CLI / web app for *security researchers*, while Phase 0b is a WordPress plugin that runs on *site owners' installations* and feeds into an existing patch pipeline. They are complementary: Phase 0b could embed wp-taint-scan as its analysis engine.

Patchstack is the dominant CVE-database competitor but does not do source-code analysis at all. Phase 0b competes on a different axis — finding vulnerabilities Patchstack doesn't know about yet — and integrates with the existing auto-patching pipeline (Phases 1-5) that Patchstack charges a premium for.

**Risk:** wp-taint-scan or FireWP could package themselves as a WordPress plugin and occupy this space first. Phase 0b's window of differentiation is ~6-12 months.

---

#### Lessons from Competitors: What to Steal, What to Skip

**PreFlight Scanner** and **Sajjetti Audit** are the two WordPress.org plugins closest to Phase 0b's space. Neither does AST taint analysis (both use pattern matching), but they've validated several UX and architectural decisions. Combined with published research from Muhan Luo (Semgrep + Claude CVE hunting), COFFSec (Semgrep methodology), and wp-taint-scan's design, a clear set of patterns emerges.

##### ✅ Adopt from PreFlight

**Pre-install ZIP scanning pipeline.** PreFlight scans plugin ZIPs *before* installation — not after. Three-tier UX: green ("ALL CLEAR" → one-click install), yellow ("WARNINGS FOUND" → advisory), red ("CRITICAL ISSUES" → confirmation dialog blocks install). Phase 0b already scans installed plugins on cron; adding a pre-install scan for the admin plugin upload/install flow is a natural extension. Implementation: hook into `wp_install_plugin` and `ajax_upload-plugin` with a non-blocking async scan that attaches a notice to the plugin row.

**Collision detection.** PreFlight's simplest checks — function name collisions, class name collisions, hook priority conflicts — are guaranteed PHP fatal errors on activation. These are easy to implement (iterate `get_defined_functions()` before/after plugin load attempt, or parse PHP files for `function`/`class` declarations), have zero false positives, and are immediately useful. Phase 0b should add these as a lightweight pre-scan before the heavyweight AST pass.

**File-type auditing inside ZIPs.** Scanning plugin archives for `.exe`, `.sh`, `.bat`, `.py` files is trivially simple and catches supply-chain attacks that AST would miss (binary payloads have no PHP AST to analyze). Add to the manifest step.

##### ✅ Adopt from Sajjetti Audit

**Privacy-first: user-initiated scans, never auto-execute.** Sajjetti's model: "All scans are user-initiated; nothing runs automatically. Files are analyzed statically — never executed. Remote analysis is disabled by default." This is the correct stance for a WordPress.org-hosted plugin. Phase 0b's cron-driven scans should clearly communicate to the admin that scans are happening, and provide a manual "Scan Now" button with visible progress.

**Multi-layer report: security + performance + quality in one view.** Sajjetti detects security, performance, and code-quality issues in a single scan, then groups them into tabs. This gives users more value per scan. Phase 0b already has the "Technical" and "Business Impact" tab split; extending to a third "Performance & Quality" tab for lightweight checks (PHP version compatibility, deprecated function usage, etc.) would match this pattern.

**File-by-file drill-down with actionable recommendations.** Sajjetti's report shows exact file + line for each finding, with a suggestion for how to fix it. Phase 0b already has file/line info from `WPIDS_Source_Scanner`; adding a fix suggestion (even a generic one like "wrap this variable with `esc_html()` before output") dramatically increases utility.

**Optional AI triage as an upgrade.** Sajjetti keeps the core scan local and free, and offers AI-powered deep analysis as a paid add-on (via API call to their cloud). This preserves privacy for the default path while offering an upgrade path for users who want deeper analysis. Phase 0b could offer the same: local AST scan is free; sending findings to an LLM for context-aware prioritization and fix generation is a premium feature.

##### ✅ Adopt from Muhan Luo's CVE Research (Semgrep + Claude)

**Pre-filter with tool, triage with LLM.** Muhan reduced 11,000 Semgrep findings → 1,400 by running them through Claude with a careful prompt. The LLM was excellent at filtering obvious false positives (dismiss pop-up AJAX callbacks, non-mutating read operations, false SQLi matches). This pipeline — SAST tool → LLM → human — is the most cost-effective approach for WordPress-scale scanning. Phase 0b should support an optional LLM-based false-positive filter, even in the free tier (user brings their own API key).

**Narrow scope per rule set.** Muhan focused on *one* vulnerability class (AJAX missing authorization) and found multiple CVEs. COFFSec did the same with five targeted rules. Phase 0b should ship with focused rule sets (XSS, SQLi, missing auth) rather than trying to detect everything at once. Users can enable/disable rule categories to control scan time and noise.

**Know the WordPress-specific LLM blind spots.** Muhan found that Claude hallucinated about WordPress security:
- Thought `$_GET`/`$_POST` values were SQL-unsafe (WordPress auto-escapes quotes in superglobals)
- Thought `media_handle_upload()` and `wp_handle_upload()` were insecure against webshell uploads (they're not, when used correctly)
- Didn't understand that `sanitize_text_field()` does NOT protect against SQL injection

Phase 0b's LLM triage prompt must include a "WordPress Security Facts" preamble that corrects these known LLM blind spots. Ship it as a versioned prompt document in the plugin.

##### ✅ Adopt from wp-taint-scan's Architecture

**Sink-op batching.** wp-taint-scan runs independent detectors per operation type (`delete`, `read`, `open`, `include`, `write`, `output`, `sql`, `action`, `call`). Each detector has its own scoring and one can't perturb another's results. This is cleaner than a monolithic "is this tainted?" pass. Phase 0b should organize its Semgrep rules into sink-op batches and run them independently.

**Access-tier severity ranking.** wp-taint-scan's most important feature: unauthenticated → critical, low-privilege user → high, nonce-only → medium, capability-checked → low. This isn't just labeling — it's the primary triage signal. Phase 0b must implement this ranking (it's the difference between "1,000 noisy findings" and "12 critical findings that need immediate action").

**Version diff for zero-day triage.** Comparing two plugin versions to see which findings were introduced is a powerful signal. If v2.0 introduces 5 new taint flows and v1.9 had none, those 5 are likely zero-days. Phase 0b should store per-version AST findings and surface the delta in the admin UI.

**Accurate sanitizer model.** wp-taint-scan correctly models that `intval()`/`absint()` clear injection taint (SQLi, XSS) but leave IDOR taint (the value is still attacker-controlled — it just happens to be a number). Most tools treat `intval()` as a universal sanitizer. Phase 0b must maintain taint-type granularity.

##### ❌ Pitfalls to Avoid

**1. Don't rely on LLM understanding WordPress internals.** Claude hallucinates about `media_handle_upload()`, WordPress superglobal escaping, and `sanitize_text_field()` capabilities. Always pair LLM triage with a hardcoded WordPress knowledge base. Mitigation: ship a `wordpress-security-knowledge.md` prompt file that corrects known LLM blind spots before any AI analysis.

**2. Don't trust `sanitize_text_field()` as a SQL sanitizer.** This pattern alone is responsible for dozens of WordPress CVEs (COFFSec found one in his very first triage session). Phase 0b's sanitizer model must explicitly distinguish XSS sanitizers from SQL sanitizers from general sanitizers. `sanitize_text_field()` → clears XSS taint only. `intval()` → clears SQLi + XSS but not IDOR. `esc_sql()` → clears SQLi only.

**3. Don't ship without baseline false-positive reduction.** Semgrep on a typical WordPress plugin produces thousands of findings, almost all false positives (Muhan's experience). Phase 0b must ship with a curated ignore list and baseline-tested rules before the first user sees it. Run against the top 100 plugins and verify ≤ 30% FPR before release.

**4. Don't start with all 10 detection categories.** PreFlight succeeded with 13 narrow checks. Muhan succeeded with 1 rule category. COFFSec used 5 rules. Broad scope = massive noise = user abandons the plugin. Phase 0b should ship with 2-3 high-signal categories (XSS, missing auth, SQLi) and add more over time based on user feedback.

**5. Don't require a paid subscription for basic functionality.** Sajjetti requires €10-75/month for AI analysis. This limits adoption and reduces the plugin's WordPress.org rating potential. Phase 0b should keep the AST scan free, and only monetize premium features: LLM triage (user brings their own API key), auto-patching pipeline integration, trend charts, and alerting.

**6. Don't implement AST taint analysis in pure PHP for production.** PHP is too slow for cross-function taint tracking on large plugins (10,000+ LOC can take 30+ seconds). Use a Go binary (wp-taint-scan), Rust library (phptaint), or Python subprocess (Semgrep). The PHP fallback (nikic/PHP-Parser) should only activate when no external binary is available, and should use a simplified intra-procedural-only mode to keep scan times under 10 seconds.

**7. Don't do monolithic passes.** A single "is this tainted?" pass that merges all sink types produces confusing results (an `echo` finding and a `$wpdb->query()` finding mixed together). wp-taint-scan's sink-op batching is the right model: run independent detectors, keep output separate, let users filter by operation type.

---

### Plugin Patch Velocity Tracking

A feature originally scoped for Phase 0 (restructuring) but never implemented: track how quickly each plugin vendor releases security patches and surface slow responders as a risk signal in the admin UI.

This is distinct from CVE detection and AST scanning — it answers a different question: *"When a vulnerability is disclosed, how long does this vendor take to fix it?"* A plugin with a history of 30-day patch windows is a supply-chain risk even if no CVE is currently active.

#### Color-Coded Risk Levels

| Color | Threshold | Meaning | Action for Site Owner |
|-------|-----------|---------|-----------------------|
| 🟢 Green | ≤ 5 hours | Vendor patches within hours of disclosure | Low concern |
| 🟡 Yellow | > 5 hours to ≤ 7 days | Vendor takes days to patch | Monitor; evaluate alternatives |
| 🔴 Red | > 7 days | Vendor takes weeks+ to patch | High concern; seek replacement plugin |
| ⚫ Gray | No data | First CVE for this vendor; no history yet | Not enough data |

Thresholds are configurable via a WordPress filter (`wpids_patch_velocity_thresholds`) so enterprises can tighten to e.g. 1 hour / 24 hours.

#### Data Sources

| Field | Source | API |
|-------|--------|-----|
| CVE disclosure date | WPScan / Patchstack / NVD API | `publishedDate` field in CVE JSON |
| Fixed-in version | WPScan / Patchstack CVE entry | `fixed_in` field |
| Fixed version release date | WordPress.org Plugin API | `GET /plugins/info/1.0/{slug}.json` → `versions` object → `last_updated` per version |
| Plugin slug | Active plugin enumeration | `wpids_get_active_plugins()` in `shared/wp-compat.php` |

#### Calculation

```
For each plugin with ≥ 1 resolved CVE:

  disclosure_date  = CVE.publishedDate        (from CVE DB API)
  fixed_version    = CVE.fixed_in              (from CVE DB entry)
  fix_release_date = wp_api.versions[fixed_version].last_updated
  patch_time       = fix_release_date - disclosure_date

  vendor_score = median(patch_time across all CVEs for this plugin's author)

  Store in wp_options: wpids_patch_velocity
  Keyed by plugin_slug → { vendor, cves_analyzed, median_hours, max_hours, last_updated }
```

The vendor score aggregates across *all* CVEs for the same plugin author (using the `author` field from the WordPress.org plugin API), so a developer who writes 10 slow-to-patch plugins is flagged once.

#### Implementation Steps

##### Step 1: Data collection on discovery cron

Add to `wpids_do_discovery()` — after existing CVE fetch, for each CVE finding:

```php
// Pseudocode for the velocity tracker
$velocity = new WPIDS_Patch_Velocity();

foreach ( $patches as $patch ) {
    if ( $patch['fixed_version'] && $patch['cve_published'] ) {
        $velocity->record_cve(
            plugin_slug  => $patch['plugin'],
            cve_id       => $patch['cve_id'],
            published    => $patch['cve_published'],
            fixed_in     => $patch['fixed_version'],
        );
    }
}

$velocity->calculate_scores();
update_option( 'wpids_patch_velocity', $velocity->get_scores() );
```

The `fixed_version` release date requires a WordPress.org API call. Cache responses with a 24-hour TTL (`set_transient('wpids_wpapi_plugin_versions_' . $slug, ...)`) to avoid rate limiting.

##### Step 2: Admin UI — Plugin inventory with velocity column

Add a "Patch Velocity" section to the admin page, showing each installed plugin with:

| Plugin | Installed | CVEs Found | Latest CVE | Patch Velocity | Trend |
|--------|-----------|------------|------------|----------------|-------|
| Kirki | 5.1.2 | 1 | CVE-2026-8206 | 🟡 3 days (median) | ➡️ Stable |
| Download Manager | 3.3.08 | 1 | CVE-2026-13733 | 🔴 14 days (median) | ⬆️ Worsening |
| WooCommerce | 9.4.3 | 0 | — | 🟢 2 hours (median) | ➡️ Stable |
| LatePoint | 2.0.5 | 2 | — | ⚫ No data | — |

The trend column tracks whether the vendor's patch time is improving, stable, or worsening based on the last 5 CVEs (linear regression on timestamps).

##### Step 3: Admin UI — Color-coded risk badges

In the existing admin table (`render_technical_table()`), add a colored pill badge next to each plugin name:

```html
<span class="wpids-velocity-badge wpids-velocity-<?php echo esc_attr( $color ); ?>"
      title="Median patch time: <?php echo esc_attr( $median_label ); ?>">
  <?php echo esc_html( $median_label ); ?>
</span>
```

CSS classes:

```css
.wpids-velocity-green  { background: #4CAF50; color: #fff; }
.wpids-velocity-yellow { background: #FFC107; color: #000; }
.wpids-velocity-red    { background: #F44336; color: #fff; }
.wpids-velocity-gray   { background: #9E9E9E; color: #fff; }
```

##### Step 4: Admin UI — Velocity trends chart

For Premium: add a small inline sparkline showing patch time trend over the last 10 CVEs per plugin. Use a simple SVG sparkline (no external charting library needed):

```php
function render_sparkline( array $times ): string {
    // Normalize [hours] → SVG polyline points
    // 80px × 20px inline SVG
}
```

##### Step 5: Alerting (Premium)

- If any plugin crosses the red threshold, send an email alert: "Plugin X has a median patch time of Y days — consider replacing it."
- If a plugin's trend is "worsening" for 3 consecutive scans, escalate to Slack/webhook.
- Aggregate vendor scores into a weekly "supply-chain risk report" emailed to the admin.

#### Data Freshness

- CVE data: refreshed each discovery cron run (hourly, default).
- WordPress.org version release dates: cached via transients, refreshed every 24 hours.
- Median scores: recalculated each cron run (new CVEs may shift the median).
- Trend: computed from the last 5 CVEs; requires ≥ 3 data points.

#### Free vs Premium

| Feature | Free | Premium |
|---------|------|---------|
| Plugin velocity badges (color dots) | ✅ Yes | ✅ Yes |
| Per-plugin median hours tooltip | ✅ Yes | ✅ Yes |
| Trend column (stable/worsening) | ❌ | ✅ Yes |
| Sparkline chart per plugin | ❌ | ✅ Yes |
| Email alerts on red-threshold crossings | ❌ | ✅ Yes |
| Supply-chain risk report (weekly) | ❌ | ✅ Yes |
| Custom threshold configuration | ❌ | ✅ Yes |

#### Dependencies

- WPScan or Patchstack API must return `publishedDate` and `fixed_in` fields. NVD API also provides `publishedDate` but requires manual CPE-to-plugin-slug mapping.
- WordPress.org Plugin API (`api.wordpress.org/plugins/info/1.0/`) is unauthenticated — no token needed, but rate limiting applies (~1 request/second). Cache aggressively.

### Dependencies

- **External binary:** One of semgrep, wp-taint-scan, or phptaint must be deployable. For managed WordPress hosts that disallow external binaries, bundle a pure-PHP fallback using nikic/PHP-Parser (slower but no dependencies).
- **Runtime:** AST parsing is CPU-intensive. For large plugins (10,000+ LOC), a single scan may take 10-30 seconds. The scan runs via WP-Cron, not on every page load.
- **PHP version:** nikic/PHP-Parser requires PHP 7.4+. Semgrep requires Python 3.8+. wp-taint-scan requires Go (but ships as a static binary).

### Success Criteria

1. The 5 test plugins (Kirki, LatePoint, Ultimate WooCommerce Auction Pro, Download Manager, Everest Forms) must each produce at least one AST finding when a real vulnerability exists in the installed version.
2. False positive rate ≤ 30% on the top 100 plugins (measured after baseline tuning).
3. Scan completes within 60 seconds per plugin (configurable timeout).
4. Findings are surfaced in the admin UI alongside CVE findings, with clear labeling to distinguish "known CVE" from "potential vulnerability detected by code analysis."
5. At least 3 test plugins show a patch velocity badge in the admin UI (🟢/🟡/🔴) within 24 hours of the first scan.
6. The velocity badges match independent manual calculation (publishedDate → fix release date) for all test plugins with resolved CVEs.
