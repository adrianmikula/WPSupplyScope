# Scan Finds Issues but Plugins Marked Green in Tech Table

## Problem

The scan log (`render_scan_log()`) correctly marks plugins as `[RED]` and shows AST findings in the AST SCAN section, but the **Technical Details** table (`render_plugin_vulnerabilities()`) shows `Secure` and `—` for the AST column on those same plugins.

**Affected**: Any plugin with AST-only findings (no CVE/OSV, no source, no JS vulns). Plugins with source or CVE findings showed the correct status because those scanners correctly set the `plugin` field.

### Example from scan log (correct)

```
[RED] Ultimate WordPress Auction Plugin
    Vulns:  6 (CVE:0 Source:0 AST:6 JS:0)
```

### Example from tech table (wrong)

```
Ultimate WordPress Auction Plugin | Secure | No data | — | — | — | —
```

## Root Cause

**File**: `free/includes/ast-scanner.php:38-41`

```php
foreach ( $file_findings as $f ) {
    $f['plugin'] = $plugin_slug;
    $f['source'] = true;
}
```

PHP `foreach` creates a **copy** of each array element. The assignments to `$f['plugin']` and `$f['source']` only modified the local copy — the original `$file_findings` array was never updated.

The unmodified findings (without `'plugin'`) were then merged into `$findings` and saved to the `wpids_ast_findings` option.

When `render_plugin_vulnerabilities()` later grouped AST findings by `$f['plugin']`, all findings fell under an empty string key (`$plugin_ast['']`), and lookups by actual plugin slug (e.g., `'ultimate-auction'`) returned nothing.

### Why the scan log was correct

The scan log (`$log_entry['ast_scan_detail']`) stores a **separate copy** of the finding data built inline in `wpids_do_discovery()` — it copies fields one-by-one from `$ast_results`. So even though the AST scanner's own `$findings` array was missing the `plugin` field, the scan log's copy was unaffected because it stored its own data structure directly.

### Why the source scanner was correct

`WPIDS_Impact_Classifier::classify_source_findings()` appends the modified `$result` to `$findings[]` after setting `$result['plugin']`:

```php
foreach ( $results as $result ) {
    $result['plugin'] = $plugin_slug;     // modifies the copy
    $findings[] = $result;                // adds the modified copy to output
}
```

## Fix

**Commit**: `free/includes/ast-scanner.php:38-41`

Changed the `foreach` to use a **reference** so modifications affect the original array:

```php
foreach ( $file_findings as &$f ) {
    $f['plugin'] = $plugin_slug;
    $f['source'] = true;
}
unset( $f );
```

## Tests Added

### `tests/AstScannerTest.php`
- **`test_scan_sets_plugin_field_correctly`** — Verifies every finding returned by `scan_plugin()` has a `plugin` field matching the slug passed. Failed before the fix, passes after.

### `tests/AdminPluginVulnerabilitiesTest.php` (new file, 7 tests)
- **`test_ast_findings_make_plugin_high_critical_in_technical_table`** — Sets up realistic scan log + AST findings for an AST-only plugin; asserts output shows `High/Critical` not `Secure`.
- **`test_ast_only_plugin_not_affected_by_empty_composer_or_source`** — Plugin with only critical/high AST findings and no other finding types must still show `High/Critical`.
- **`test_plugin_with_no_findings_shows_secure`** — Plugin with zero findings from all scanners shows `Secure`.
- **`test_multiple_plugins_with_different_ast_counts`** — Two plugins with different AST finding counts both appear and show correct status.
- **`test_mixed_findings_all_contribute_to_status`** — Medium-risk AST findings produce `Medium/Low` status.
- **`test_slug_mismatch_does_not_cause_false_negative`** — Plugin with nested directory path (`vendor/plugin/plugin.php`) still matches AST findings by slug.
- **`test_highest_risk_badge_reflects_ast_findings`** — The overall risk badge in `render_page()` reflects critical AST findings.

## Verification

- 219 tests pass, 565 assertions, 0 failures.
- ZIP rebuilt via `scripts/build.sh`.
- All scanners confirmed: source scanner and JS scanner set the `plugin` field correctly. Only the AST scanner had the foreach-copy bug.
