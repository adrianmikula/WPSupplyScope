# Roadmap Current Status

> Generated: 2026-07-04

---

## Phase 0: Free Plugin Audit-Only Restructuring

**Status: Complete** (Implemented 2026-07-02)

The free plugin has been restructured into a read-only audit/reporting tool. All patching code
(apply, rollback, health-check, zip-backup, package-patcher) has been moved from `free/includes/`
to `premium/includes/`. The premium loader now requires the moved files. The free plugin retains
only: Composer dependency scanning (`manifest.php`), CVE API client for vulnerability discovery
(`cve-client.php`), and a read-only admin UI showing vulnerabilities.

The premium module now contains: patcher, rollback, health-check, zip-backup, package-patcher,
stability-gate, soak-timer, canary, schedule, and telemetry. See
`00_phase_0_free_audit_only_restructuring.md` for full details.

---

## Phase 0b: AST-Based Vulnerability Scanning for WordPress Plugins

**Status: Not Started**

Adds AST-level taint analysis to replace the current grep-based `WPIDS_Source_Scanner`.
Detects XSS, SQLi, CSRF, privilege escalation, auth bypass, IDOR, and RCE by tracing
untrusted user input (`$_GET`, `$_POST`) through plugin source code to dangerous sinks
(`echo`, `$wpdb->query()`, `eval`) without sanitization.

Closes the fundamental detection gap where CVE-database lookups and function-name grepping
miss logic-flaw vulnerabilities — the category that every test plugin (Kirki, LatePoint,
Ultimate WooCommerce Auction Pro, Download Manager) fell into.

See `00_phase_0b_ast_scanning.md` for full details.

---

## Phase 1: Cloud Backend & Patch Authorship Pipeline

**Status: In Progress — Supabase as primary backend, complex backend deferred**

Using Supabase (PostgreSQL + Edge Functions + RLS) as the initial cloud backend and API. No separate API server needed at this stage. The plugin client (consumption side) is complete and ready to connect to Supabase.

- **Plugin client: Complete.** `WPIDS_CVE_Client`, `WPIDS_Patcher`, `WPIDS_Rollback`, `WPIDS_Health_Check`, and `WPIDS_ZipBackup` are implemented. API contract defined.
- **Supabase project setup: In progress.** Schema migration to bring live table in line with roadmap design is needed.
- **`get-patches` Edge Function: Not started.** Maps plugin requests to Supabase DB queries, signs response with Ed25519.
- **Ed25519 key management: Not started.** Generate keypair, store in Edge Function secrets, update `signature-verification.php`.
- **`report-outcome` Edge Function: Not started.** Accepts outcomes from premium clients.
- **CVE ingestion (`ingest-cves`): Not started.** Can run as a local cron job or GitHub workflow on a developer machine — no cloud hosting required initially. Polls multiple feeds, deduplicates, creates pending records in Supabase.
- **Patch generation (Approach A: upstream git diff / Packagist tarball): Script exists.** `patch-draft.php` is implemented and verified for the upgrade path. LLM fallback (Approach C via OpenRouter) is ready but blocked by missing `source_version` schema field. Authorship pipeline can also run locally (cron / GitHub Actions) and write results to Supabase.
- **Human review workflow: Not started.** Admin UI or process around `status = 'published'` toggle.
- **RLS policies: Not started.** Anon key restrictions for plugin queries.
- **Slack alerting (`alert-on-failures`): Not started.**
- **Premium stability gates: Not started.** Designed in premium code; depend on telemetry flowing through Supabase.
- **`plugin_poll_counters` / version popularity telemetry: Not started.** Schema and Edge Function (`ingest-poll`) designed but not deployed.

**Deferred:** A more complex standalone backend (custom API server, dedicated infrastructure beyond Supabase) is not needed initially. Supabase handles the full MVP cloud role.

---

## Phase 2: Upgrade-First Patch Generation

**Status: Partial — Core Script Working, LLM Path Blocked**

- **`scripts/patch-draft.php`: Implemented and verified.** Upgrade path works end-to-end.
- **Packagist tarball fetching (`fetch_packagist_dist_tarball`): Implemented.** Works for discrete version strings.
- **LLM fallback path (`--force-llm`): Blocked.** Fails because `library_version` is a semver constraint range, not a resolvable version. Needs a `source_version` field added to the schema.
- **Supabase `security_patches` schema: Mismatch.** Live table lacks several planned columns (`remediation_type`, `upgrade_metadata`, `composer_contract`, `affected_package_paths`, `upgrade_priority`, `cve_description`). Script updated to avoid writing missing columns.

---

## Phase 3: Composer Vendor Patching Strategy

**Status: Design Defined — Runtime Changes Not Started**

- **Schema: Partially present.** `upgrade_failed` and `upgrade_failure_reason` exist in the live table. Most planned schema extensions (`remediation_type`, `upgrade_metadata`, `composer_contract`, `affected_package_paths`) are missing.
- **`patch-draft.php`: Updated** to work with existing columns only.
- **Runtime changes (patcher branching, rollback scoping, manifest tracking, health check probes, patch-applied registry): Not started.**
- **Admin UI patch history and rollback button: Not started.**

---

## Phase 4: Diff-Based Patch Deployment & Lifecycle

**Status: Not Started — Upgrade Path Verified, Diff Lifecycle Absent**

- **`patch-create-diff.php`: Not started.** `patch-draft.php` still produces `type: "replace"` with base64 content.
- **Unified diff storage (`type: "patch"`): Not started.**
- **Security-only diff extraction (LLM step): Not started.**
- **Lifecycle tables (`patch_trials`, `patch_plugin_versions`, `patch_plugin_failures`): Not started.**
- **Stability/trial/stable views: Not started.**
- **`php -l` pre/post check, CLI tooling (`patch-trial.php`, `patch-promote.php`, etc.): Not started.**
- **End-to-end pipeline partially verified for upgrade-first path only.**

---

## Phase 5: Auto Plugin CVE Patching (Premium Cron)

**Status: Design Complete — Not Implemented**

No implementation has started. This phase depends on the stable deployment pipeline from Phases 1–4. The design document covers premium cron auto-apply, severity gates, schedule windows, canary %, and soak timers.

---

## Phase 6: Patch Validation Testing

**Status: Design Complete — Not Implemented**

No implementation has started. Defines two testing layers:
- **Layer 1: AST/semantic validation** (static, no WordPress required) — tests structural validity after patch application.
- **Layer 2: wp-phpunit integration tests** (runtime, WordPress required) — tests actual plugin behavior post-patch.

CI pipeline wiring (`.github/workflows/ast-validation.yml`, `integration-tests.yml`) not started.

---

## Phase 7: Theme Patch Support

**Status: Design Complete — Not Implemented**

No implementation has started. Extends the patch engine from plugins to themes. Schema ALTERs, manifest `scan_themes()` method, patcher path resolution generalization, rollback scope changes, and admin UI updates are all planned but not started.

---

## Phase 8: Exposure Mapping Scans

**Status: Strategic Analysis — Not Implemented**

No implementation has started. This is a competitive positioning and product-strategy document covering remote scanning, compliance reports, and MSP deliverables. No technical spec or current-state implementation details are included.

---

## Phase 9: CDN Script Inventory & Community Hash Consensus

**Status: Future Concept — Not Implemented**  
*Split from previous Phase 10 (Advanced Protections).*

No implementation has started. Marked as "Future (Infrastructure-Intensive)." Addresses threat categories newly visible in the June 2026 WordPress supply-chain compromises (UpdraftPlus / Awesome Motive), focusing on externally-hosted script integrity:

- **CDN script inventory.** Headless browser fleet to inventory every externally-hosted `<script src>` emitted on wp-admin and front-end pages, tied back to the enqueuing plugin via `wp_enqueue_script` attribution.
- **Community hash consensus database.** Fleet-wide pooling of observed script hashes across installs to detect silent CDN asset substitution without needing a single canonical copy. Change velocity and cross-site consensus serve as the anomaly signal.

Requires headless browser fleet and community-scale hash collection infrastructure.

---

## Phase 10: Self-Hiding Plugin Detection & Behavioral Anomaly Detection

**Status: Future Concept — Not Implemented**  
*Split from previous Phase 10 (Advanced Protections).*

No implementation has started. Addresses detection of novel WordPress compromise patterns observed in June 2026:

- **Filesystem-vs-API state reconciliation.** Catch self-hiding plugins by globbing `wp-content/plugins/` directly and diffing against `get_plugins()` / `/wp/v2/plugins` to identify directories present on disk but absent from the API-reported list.
- **WP-capability-aware behavioral anomaly detection.** Flag new-admin/plugin-install events missing standard nonce/referer patterns, distinguishing automated/REST-driven actions from human-driven wp-admin form submissions.

---

## Phase 11: Ownership Transfer Monitoring, IOC Signatures & Blast-Radius Analysis

**Status: Future Concept — Not Implemented**  
*Split from previous Phase 10 (Advanced Protections).*

No implementation has started. Addresses supply-chain and ecosystem-level threat modeling:

- **Plugin ownership/transfer monitoring.** Track WordPress.org author/commit metadata for ownership changes and flag suspicious post-transfer commit patterns (e.g., EssentialPlugin-style acquisitions).
- **WP-specific IOC signatures.** Static analysis on flagged script diffs looking for `wordpress_logged_in_` cookie checks, `/wp/v2/users` calls, `wp-admin` path targeting, obfuscated `atob()`/`eval()` chains, and newly-registered/typosquatted exfiltration domains.
- **Graph-based blast-radius analysis.** Multi-hop relationship modeling (CVE → package → plugin → CDN endpoint → vendor account → sibling products) using a graph database to answer "if this CVE is exploited, what is the full cross-site blast radius." Apache AGE inside Postgres is the preferred starting point before evaluating dedicated graph infrastructure.

Requires headless browser fleet, Go/Rust orchestration for browser-parallel parsing and signature matching, and graph database infrastructure. Highest cost and highest differentiation of all phases.

---

## Phase 12: Patch Velocity API Service

**Status: Proposed — Not Started**  
*Split from Phase 0b (AST scanning) — addresses the patch-velocity data gap identified in `docs/investigations/patch-velocity-no-data.md`.*

No implementation has started. The current per-install velocity calculator is mathematically sound but data-starved: no existing public API supplies both `cve_published` and `fixed_version` for WordPress plugins without requiring an API key or rate-limited token.

This phase proposes building and publishing the **WPIDS Patch Velocity API** (`api.wpids.org`) — a no-auth, rate-limited public API that answers the WordPress-domain question: **"How quickly does the author of this plugin respond to published vulnerabilities?"**

**Scope:**
- Nightly ingestion of plugin CVEs from WPScan / WPVulnerability / NVD
- WordPress.org `downloads.wordpress.org` Last-Modified headers as patch-release timestamps
- Postgres `patch_velocity` table with per-CVE history
- Cloudflare Worker or Supabase Edge Function serving `GET /v1/velocity/{slug}`
- WPIDS plugin client calls API first, falls back to existing live-calculation path

**Marketing positioning** (references `docs/marketing/zero_day_collapse_and_predictive_simulation.md` and `docs/marketing/three_layer_detection_stack.md`):
> "We don't just detect vulnerabilities — we measure how fast the WordPress ecosystem fixes them."

- First-mover in "WordPress Patch Velocity" as a defined category
- Bridges Layer 1 (reactive CVE detection) and the predictive simulation layer
- Competitive moat: no other WordPress tool publishes maintainer-responsiveness metrics
- Free tier: velocity badges for all scanned plugins; Premium: historical trend charts + fleet-wide reports

**Success criteria:**
- API returns data for ≥ 80% of queried slugs
- 99th-percentile latency < 200ms
- End users require zero auth / zero API keys
- ≥ 50% of scanned plugins show a colored badge (up from 0%)

See `12_patch_velocity_api.md` for full architecture and implementation plan.
