---
# Phase 0: Free Plugin Audit-Only Restructuring
> **MVP Priority:** Complete  
> **Depends on:** —  
>
> Restructures the free plugin into a read-only audit/reporting tool by moving all patching code
> (apply, rollback, health-check, zip-backup, package-patcher) to the premium module.

---

## Status: **Complete** (Implemented 2026-07-02)

### What was done

1. **Moved 5 files** from `free/includes/` → `premium/includes/`:
   - `patcher.php` — Core patching engine
   - `rollback.php` — Pre-patch file backup/restore, package archive store
   - `health-check.php` — Post-patch health verification (HTTP, probe, error log)
   - `zip-backup.php` — Full plugins directory ZIP backup/restore
   - `package-patcher.php` — Packagist dist archive download/subtree replace, composer update

2. **Updated internal paths** in `premium/includes/patcher.php` — changed `require_once` from `WPIDS_PLUGIN_DIR . 'includes/package-patcher.php'` to `__DIR__ . '/package-patcher.php'`

3. **Updated `premium/loader.php`** — added 5 `require_once` lines for the moved files

4. **Rewrote `free/wp-insecure-dependency-scanner.php`**:
   - Removed `require_once` lines for moved files
   - Removed `wpids_handle_manual_apply()` function
   - Removed `wpids_detect_plugin_updates()` function
   - Kept discovery cron (`wpids_do_discovery`, `wpids_activation`, `wpids_deactivation`)

5. **Refactored `free/admin/ui.php`**:
   - Removed `handle_rollback()` method
   - Removed `admin_post_wpids_rollback` action registration
   - Removed Apply buttons, Rollback buttons, Actions column
   - Changed section header from "Available Patches" to "Vulnerable Dependencies"

6. **Cleaned up `free/admin/js/admin.js`** — removed apply/rollback confirmation listeners

7. **Updated `composer.json`** — added `premium/includes/` to classmap

8. **Updated all tests** — paths, removed rollback/apply tests, fixed pre-existing bugs

### Phase 0b: Business impact categorisation (2026-07-02)

1. **Created `free/includes/impact-classifier.php`** — Maps CVE/patch findings to business impact categories based on the [AI-Era Vulnerability Scanner](https://github.com/adrianmikula/AgentSkills/tree/main/ai-era-vulnerability-scanner) taxonomy:
   - 🔑 Account Access — credential theft, session hijacking, auth bypass
   - 📦 Data Leak — exposure of sensitive data (PII, source code, secrets)
   - 💰 Financial Theft — direct monetary loss, payment diversion, invoice fraud
   - 💀 Ransomware — denial-of-access via destructive payloads with extortion
   - ⏱️ Outage — service disruption, plugin takedown, site unavailability
   - 🎨 Defacement — site visual manipulation, malicious redirects, reputation harm
   - Classification uses CVE description keywords, CVSS scores, and package context

2. **Added PHP source text scanning** to the discovery cron — searches plugin source files for:
   - Hardcoded API keys / secrets patterns (Cat 10: secrets sprawl)
   - Dangerous PHP function usage (`eval()`, `exec()` with dynamic input) (Cat 17: code injection surface)
   - These are reported as additional findings alongside CVE data

3. **Added Business Impact toggle** to admin UI — switch between:
   - "Technical Details" — existing CVE view (CVE ID, library, severity)
   - "Business Impact" — category-grouped view with icons, risk ratings, plain-language business consequences

4. **Created `docs/processes/skill-sync.md`** — documented workflow for syncing vulnerability categories from the AgentSkills upstream repository

5. **Upstream categories skipped** (not detectable via Composer audit or PHP text search): CI/CD pipeline hardening, zero-trust inner perimeter, frontend bundle exposure, runtime defense (bot detection, rate limiting), auth perimeter guards, CDN/vendor script integrity — these require infrastructure-level access, not plugin-level audit.

### Remain in free plugin (read-only)

- `includes/manifest.php` — Composer dependency scanner
- `includes/cve-client.php` — CVE API client for vulnerability discovery/reporting
- `admin/ui.php` — Read-only admin UI showing vulnerabilities and patch log
- `uninstall.php` — Option cleanup

### Remaining in premium module

- `includes/patcher.php`, `rollback.php`, `health-check.php`, `zip-backup.php`, `package-patcher.php`
- `loader.php` — Premium loader
- `telemetry.php` - Telemetry reporting
- `stability-gate.php` — Stability gate for patch application
- `soak-timer.php` — Soak timer for patch rollouts
- `canary.php` — Canary deployment
- `schedule.php` — Patch schedule window
