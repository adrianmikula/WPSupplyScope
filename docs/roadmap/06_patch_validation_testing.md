---
# 7. Patch Validation Testing
> **MVP Priority:** Secondary (Quality Gate)  
> **Depends on:** #3, #5  
>  
> AST/semantic validation (Layer 1) and wp-phpunit integration tests (Layer 2). CI pipeline wiring. Catches broken patches before they reach production.
---


Two complementary testing layers for patch quality assurance. Each addresses a different risk vector.

---

## Layer 1: AST / Semantic-Tree Validation (Static, No WordPress Required)

**What it tests:** Whether the patched PHP is syntactically valid and structurally sound.

**How it works:**
- Parse original file → PHP-Parser AST
- Apply the patch (diff or replace) → patched content
- Parse patched content → PHP-Parser AST
- Compare ASTs: ensure only expected nodes changed, no syntax errors, no dropped classes/functions

**What it catches:**
- Truncated diffs that produce syntax errors
- Wrong file paths in patch payloads
- AST structure that diverges unexpectedly (e.g., missing function after patch)
- Base64 decode failures in `replace` type patches
- Non-PHP content passed off as a patch

**What it does NOT catch:**
- Runtime behavior changes (logic errors introduced by LLM)
- WordPress API compatibility issues (hooks, filters, database queries)
- Side effects (file permissions, directory creation, autoloading conflicts)

**When to run:** Every time a patch draft is created or modified. Gate before publishing to trial.

**Confidence level:** High for structural validity. Low for behavioral correctness.

**Key properties:**
- No WordPress installation required
- No database required
- Runs in <50ms per file
- Fully deterministic, no network calls
- Can run in CI on every commit

---

## Layer 2: wp-phpunit Integration Tests (Runtime, WordPress Required)

**What it tests:** Whether the patch actually works inside a real WordPress environment.

**How it works:**
- Boot WordPress via the official WP PHPUnit test suite (`wp-phpunit/wp-phpunit`)
- Create a test plugin or install a real plugin into `wp-content/plugins/`
- Apply the patch to the plugin's files
- Run functional assertions: does the plugin still load? Do its public functions still return expected values? Does the vulnerability pattern no longer exist?

**What it catches:**
- Runtime fatal errors from patched code
- Missing dependencies or class autoloading breaks
- WordPress hook/API contract violations
- Actual CVE closure (pattern no longer present in AST of patched file)
- File permission issues, directory creation failures

**What it does NOT catch:**
- Performance regressions (unless explicitly probed)
- Visual/UX regressions in admin or frontend
- Database migration issues
- Compatibility with every possible plugin/theme combination

**When to run:** Before promoting trial → stable. Spot-check on draft patches for high-severity CVEs. Can run in CI with a MySQL service container.

**Confidence level:** High for runtime validity on the tested plugin+WP+PHP combination. Medium for cross-plugin compatibility.

**Key properties:**
- Requires WordPress test suite installation (`install-wp-tests.sh`)
- Requires MySQL/MariaDB
- Runs in ~2-5s per test case
- Can use `WP_UnitTestCase` for WP-aware assertions
- Can run against multiple WP versions for compatibility matrix

---

## Source Code Acquisition

Patches are applied to **plugin code on the site**. For offline validation, the test harness needs copies of that plugin code. Three sources, ordered by reliability:

| Source | When Used | How To Fetch |
|---|---|---|
| **Packagist tarball** | Libraries installed via Composer (vendor/ deps) | `scripts/lib/packagist.php::fetch_packagist_dist_tarball()` — already implemented. Downloads `https://repo.packagist.org/p/{vendor}/{package}.zip` and extracts. |
| **WordPress.org SVN** | Plugins distributed via wordpress.org | `svn checkout --depth empty https://plugins.svn.wordpress.org/{slug}/ && svn update --set-depth infinity {slug}/trunk` or use `https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]={slug}` for metadata. |
| **Plugin bundle manifest (live site)** | Premium/private plugins not on Packagist or .org | The agent on the site already has the code. Tests can accept a local fixture copy uploaded manually, or the CI can pull from a staging site via WP-CLI `wp plugin export`. |

**Recommendation:** Start with Packagist (already working for vendor deps) and wordpress.org SVN. Premium plugin testing can be deferred to a manual fixture approach until the pipeline is stable.

---

## Recommended CI Pipeline

```
PR / commit → AST validation (Layer 1, always)
              ├── parse all patch files
              ├── apply patch
              ├── re-parse → AST
              └── assert structural equivalence except for patched nodes

Nightly / manual → wp-phpunit integration (Layer 2, for draft + trial patches)
                   ├── boot WP test environment
                   ├── install target plugin from SVN/Packagist
                   ├── apply patch
                   ├── run health probes
                   └── assert CVE pattern is gone
```

**Why split rather than choose one:**
- AST validation is cheap and fast — run it on every patch creation to catch obvious breakage before human review.
- wp-phpunit is expensive (DB, WP install) — run it selectively on patches that pass AST validation and are candidates for trial promotion.
- Neither alone is sufficient. A patch can have a perfect AST and still crash at runtime. A patch can survive runtime on one plugin version and break on another.

---

## Implementation Plan

### Step 1: AST validation test utilities (`tests/lib/ast-validator.php`)
- `wpids_validate_patch_ast(string $originalContent, string $patchedContent, string $filePath): AstValidationResult`
- Parses both files with `PhpParser\ParserFactory`
- Uses `PhpParser\NodeDumper` for structured comparison
- Checks: parse success, node count delta within bounds, critical nodes (class/function) preserved, no syntax errors

### Step 2: Source code fetcher (`scripts/lib/source-fetcher.php`)
- `wpids_fetch_plugin_source(string $slug, string $version = 'trunk'): string` — SVN checkout
- `wpids_fetch_packagist_source(string $vendor, string $package, string $version): string` — wraps existing `fetch_packagist_dist_tarball`
- Returns extracted source directory path, or throws on failure

### Step 3: AST integration test suite (`tests/PatchAstValidationTest.php`)
- Fixture-based: copy a real vulnerable plugin into `tests/_fixtures/plugins/`
- Test cases: apply a stored patch, validate AST before/after
- Test cases: apply a broken patch, assert AST validation catches it
- Test cases: verify that a known-good patch from a real CVE passes

### Step 4: wp-phpunit integration test suite (`tests/integration/PatchRuntimeTest.php`)
- Separate phpunit.xml configuration pointing at WP test suite
- Uses `WP_UnitTestCase`
- Installs a test plugin, applies patch, asserts plugin loads, asserts specific functions work
- Tests CVE pattern absence via simple string/AST check on patched file

### Step 5: CI wiring
- `.github/workflows/ast-validation.yml` — runs on PR, no services needed
- `.github/workflows/integration-tests.yml` — nightly, requires MySQL service
- Composer scripts: `composer test:ast`, `composer test:integration`, `composer test:all`
