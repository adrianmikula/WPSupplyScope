# Petition-Model Backend: Supabase + CLI Scripts + Testing Build

## Confirmed Decisions
- Petition model first; automation deferred.
- CVE sources: Packagist + OSV.dev only.
- Feed-poll script creates `status: 'draft'` records; human reviews via Supabase Studio → flips to `published`.
- Standalone PHP scripts in `scripts/`, outside WP runtime.
- Secrets in gitignored `.env` at project root.
- Plain OpenRouter chat completions → full file content, `operation: 'replace'`.
- Third build: **testing** — fetches drafts only, skips published, reports outcomes with `is_draft: true`.
- Test outcomes stored in `outcomes.is_draft` and excluded from `stability` / `outcome_stats` views.

---

## Task List

### 1. Supabase project + schema migration
1. Create Supabase project; capture URL, anon key, service-role key.
2. Apply schema (roadmap `patches`, `outcomes` tables + `stability` + `outcome_stats` views).
3. Add `is_draft BOOLEAN DEFAULT false` to `outcomes`.
4. Update `stability` and `outcome_stats` views to `WHERE o.is_draft = false`.
5. Apply existing RLS policies (anon: SELECT published patches, INSERT outcomes only).
6. Generate Ed25519 keypair; store private key as Edge Function secret `ED25519_PRIVATE_KEY`; place public key into `shared/signature-verification.php`.

### 2. Edge Functions (Deno/TS)
- **`get-patches`** (published only): POST → `status = 'published'` patch lookup + semver match + Ed25519 sign → response.
- **`get-patches-draft`** (drafts only): identical to above but `status = 'draft'`.
- **`report-outcome`**: accepts `(patch_id, outcome, plugin_slug, plugin_version, wp_version, php_version, is_draft)` → INSERT into `outcomes`.

Each function uses `SUPABASE_SERVICE_ROLE_KEY`; respects RLS for operator tools.

### 3. Scripts framework (`scripts/`)
Create:
- `.env.example` (SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY, OPENROUTER_API_KEY)
- `lib/env.php` — dotenv loader
- `lib/supabase.php` — REST client (list/insert/update/query)
- `lib/openrouter.php` — chat completion wrapper, low temp
- `lib/packagist.php` — Packagist security-advisories API + RSS delta detection
- `lib/osvdev.php` — OSV.dev `/v1/query` for Packagist ecosystem
- `lib/semver.php` — version range match against plugin's installed versions
- `lib/git.php` — clone library, get fix commit, run `git diff`

### 4. `scripts/cve-poll.php`
- `--env`, `--since` (ISO date for incremental polling)
- Poll `https://packagist.org/api/security-advisories/?since=<ts>` for new/changed advisories.
- For each advisory, cross-check OSV.dev Packagist ecosystem for the same package (enrich CVE ID, CVSS, fix commit, description).
- Filter to configurable known-library list (or all if none specified).
- Dedup against existing `patches.cve_id`.
- INSERT draft records (`status: 'draft'`, `files: null`) into Supabase via service-role.
- Log inserted CVE IDs to stdout for operator audit.

### 5. `scripts/patch-draft.php`
- `--env`, `--cve CVE-YYYY-NNNNN` (required), `--model openai/gpt-4o-mini` (default)
- Fetches the draft `patches` row by `cve_id`.
- From OSV/Packagist data: identify `library_name`, `library_version`, `patched_version`, fix commit SHA.
- Clone repo at affected version tag into `/tmp`.
- `git diff <fix-commit>^..<fix-commit> -- '*.php'` to enumerate changed PHP files.
- For each changed file:
  - Read post-patch content from `<fix-commit>`.
  - Build prompt: CVE metadata + description + vulnerable source code.
  - Call OpenRouter chat completion (plain, no tool calls) → receive full patched file content.
  - `base64_encode`, `sha256` of raw content.
- UPDATE `patches` row with `files` array, `status: 'draft'`.

### 6. `scripts/patch-list.php` and `scripts/patch-list-drafts.php`
- Thin wrappers around Supabase list queries.
- Output: `cve_id`, `library`, `status`, `files_count`, `created_at`.
- `patch-list-drafts.php` filters `status = 'draft'` only.

### 7. Third plugin build: **testing**
- Add `testing/` directory (initially `loader.php` only).
- Update `scripts/build.sh`:
  - New target `testing` (after premium).
  - Injection of premium block + testing block into main plugin file.
  - Read `WPIDS_CVE_API_URL_DRAFT` from `.env`; inject `define( 'WPIDS_CVE_API_URL_DRAFT', ... )` into testing build (used by `cve-client.php` when testing module loads). Or set `WPIDS_CVE_API_URL` directly to the draft edge function URL in the build.
- `testing/loader.php`:
  - On `init`: load testing module.
  - Override `WPIDS_CVE_API_URL` to the `get-patches-draft` Edge Function URL (provided at build time via `.env`).
  - Hook `wpids_patch_applied` to additionally report outcome to `report-outcome` with `is_draft: true` payload.
- Build artifacts: `build/wp-insecure-dependency-scanner-testing.zip`.

### 8. Outcome reporting integration
- `premium/telemetry.php` already reports outcomes; ensure it sends `is_draft` derived from a filter/hook so the testing build can override it.
- Testing loader injects its own outcome reporter OR extends premium telemetry's payload.

### 9. Validation (manual)
1. Build testing zip; install on local WP. Cron runs → admin page shows draft patches only.
2. Run `scripts/cve-poll.php` with Packagist + OSV credentials → confirm 1–2 draft rows appear in Supabase Studio.
3. Open one draft in Studio, change `status = 'published'` → free plugin picks it up via `get-patches`.
4. Pick a CVE with known fix commit; run `scripts/patch-draft.php --cve ...` → confirm `files[]` populated in draft.
5. Apply the draft via testing plugin → confirm outcome row with `is_draft: true` appears, and `stability` view ignores it.
6. Publish the draft → free plugin now receives it; testing plugin no longer fetches it.

---

## Out of Scope (phased later)
- Automated feed-based patch authoring (this plan only handles operator-driven drafting).
- LLM cost-routing / `min_coding_score` automation.
- Supabase Cron for failure alerting (`alert-on-failures`).
- Premium `severity-gate.php` (settings UI + logic).
- `alert_sent_at` flag in patches.
- CI/CD automation of the scripts.

---

## Risks
- OpenRouter output may not compile as valid PHP; always produce `draft`, never auto-publish.
- Packagist security-advisories API rate limits: backoff + cache `since` timestamp per poll.
- OSV.dev has no Packagist-specific rate limit today but could shift; implement exponential backoff.
- Testing build must share the same Ed25519 public key as free/premium so signatures verify.
