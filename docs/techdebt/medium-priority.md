# Medium Priority Technical Debt

## TD-06: No Anomaly Detection or Alerting on Patch Failures

**Severity:** 🟡 Medium | **Category:** Cat 21 — Anomaly Detection | **Chain:** Chain-amplifier

### Description

Patch failures are logged to the `wpids_patch_log` option but there is no alerting mechanism. If the site is being actively exploited, the site owner will not know unless they manually check the admin page. There are no:
- Baseline metrics for normal patch success rates
- Error-rate thresholds to trigger alerts
- Email, webhook, or dashboard notifications

### Exploitation Scenario

1. Attacker slowly introduces patch failures over weeks to test defense responses
2. No one notices the failures → attacker iterates on exploit until it works
3. Silent data exfiltration via telemetry channel goes undetected

### Recommended Fix

1. Add error-rate monitoring: if patch failure rate exceeds 5% in an hour, send email to admin
2. Integrate with WordPress `wp_mail()` for instant alerts
3. Add an option for webhook notifications (Slack, Discord)
4. Add a WP-Cron-based health summary that runs daily and reports anomalies

**Tools:** WordPress `wp_mail()`, custom WP-Cron job, third-party uptime monitoring

---

## TD-07: SHA-256 Algorithm Hardcoded With No Abstraction Layer

**Severity:** 🟡 Medium | **Category:** Cat 16 — Crypto-Agility | **Chain:** Standalone

### Description

The plugin uses `hash('sha256', ...)` and `hash_file('sha256', ...)` directly with no abstraction layer. If SHA-256 is weakened or a migration is needed (e.g., to SHA-3 or a quantum-safe hash), every call site must be updated individually. There is no single configuration point for algorithm selection.

### Affected Files

| File | Line | Call |
|------|------|------|
| `shared/file-hash.php` | 9 | `hash_file( 'sha256', $path )` |
| `shared/file-hash.php` | 15 | `hash( 'sha256', $content )` |
| `premium/telemetry.php` | 24 | `hash( 'sha256', home_url() )` |
| `premium/canary.php` | 11 | `hash( 'sha256', home_url() )` |

### Recommended Fix

1. Create a `wpids_hash()` wrapper function that reads the algorithm from a constant (`WPIDS_HASH_ALGO`, defaulting to `sha256`)
2. Add a migration path comment for future SHA-3/SHAKE support
3. Replace all direct `hash()` and `hash_file()` calls with the wrapper
4. Use `hash_algos()` to validate the configured algorithm is available at runtime

```php
function wpids_hash( $data, $raw = false ) {
    $algo = defined( 'WPIDS_HASH_ALGO' ) ? WPIDS_HASH_ALGO : 'sha256';
    return hash( $algo, $data, $raw );
}
```

**Risk context:** NIST post-quantum hash standards are expected in 2027-2028. Migration today is a low-cost refactor; deferring makes it a costly find-and-replace across the entire codebase.

**Reference:** NIST FIPS 202 (SHA-3), FIPS 205 (SLH-DSA)

---

## TD-08: `ini_get` Monkey-Patching Permitted via Patchwork

**Severity:** 🟡 Medium | **Category:** Cat 12 — Build/Test Tooling Audit | **Chain:** Enables-next-step

### Description

`patchwork.json` permits redefining `ini_get` during tests. This is used by `health-check.php` to mock the PHP error log path. If the `vendor/` directory with Patchwork is deployed to production (e.g., via `.distignore` misconfiguration), `ini_get` behavior could be altered at runtime.

### Risk Factors

1. `vendor/` is currently excluded by `.distignore` — this is the only defense
2. A single `.distignore` misconfiguration would expose Patchwork in production
3. `ini_get('error_log')` is called in production code at `health-check.php:32`

### Recommended Fix

1. Add a runtime context guard: only apply Patchwork overrides when `WP_TESTS_DOMAIN` is defined
2. Add a test bootstrap check that verifies Patchwork is only active in test context
3. Add a CI check that confirms `vendor/` is not present in the built ZIP

**Reference:** `patchwork.json`, `free/includes/health-check.php:32`, `composer.json` (dev dependencies)

---

## TD-09: No SAST or Security Review Gates for AI-Generated Code

**Severity:** 🟡 Medium | **Category:** Cat 15 — AI Code Review | **Chain:** Chain-amplifier

### Description

The plugin was developed with AI assistance (evidenced by `SKILL.md` and AI-pattern documentation files), but there are no dedicated security review gates for AI-generated code contributions. The CI pipeline (added as part of critical fixes) does not yet include SAST scanning.

### Missing Controls

1. **No SAST integration:** CodeQL, semgrep, or Trivy not yet in CI
2. **No CODEOWNERS:** No required approvals for security-sensitive paths
3. **No `[skip ci]` protection:** No branch protection rules preventing CI bypass
4. **No pre-commit hooks:** No trufflehog, git-secrets, or eslint pre-commit checks

### Recommended Fix

1. Add CodeQL to CI as a required status check
2. Add `CODEOWNERS` file requiring at least one approval for:
   - `/free/includes/` (patch application logic)
   - `/shared/` (crypto, HTTP, file handling)
   - `/premium/` (telemetry, stability gating)
3. Enable branch protection on `main`:
   - Require PR before merging
   - Require status checks to pass
   - Require branches to be up to date
   - Dismiss stale approvals
4. Add trufflehog pre-commit hook for secret scanning

**Tools:** GitHub CodeQL, semgrep, trufflehog, husky, lefthook

---

## TD-10: Identifiable User-Agent in Health Check Traffic

**Severity:** 🟡 Medium | **Category:** Cat 18 — Bot/AI Crawler Detection | **Chain:** Enables-next-step

### Description

The health check at `health-check.php:20` uses a telltale User-Agent string (`WPInsecureDependencyScanner/1.0.0`) and runs on a predictable hourly schedule. A network observer can fingerprint all sites using this plugin and correlate health check activity with patch events.

### Detection Signature

```
User-Agent: WPInsecureDependencyScanner/1.0.0
```

### Exploitation Scenario

1. Attacker monitors traffic to identify sites with this User-Agent pattern
2. Creates a target list of all WordPress sites running the plugin
3. Times exploits to coincide with health check windows (predictable hourly cron)
4. Uses health check timing to determine when patches have been applied

### Recommended Fix

1. Randomize health check timing within a window around the scheduled time
2. Use a generic or randomized User-Agent for health check requests
3. Add a configurable jitter to the health check schedule
4. Consider using a WordPress heartbeat action instead of a fixed cron interval

**Reference:** `free/includes/health-check.php:18-29`, `free/wp-insecure-dependency-scanner.php:57-61`
