# Releasing

## Prerequisites

- PHP 7.4+ with `zip` extension
- Bash
- `.env` file with premium API credentials (premium builds only)

## Build

```bash
./scripts/build.sh
```

Outputs:
- `build/wp-insecure-dependency-scanner.zip` — free version (WordPress.org-ready)
- `build/wp-insecure-dependency-scanner-premium.zip` — premium version

## Preflight Check

Before submitting the free ZIP to WordPress.org:

```bash
./scripts/preflight-check.sh
```

This runs grep-based checks for tiering language, premium concept identifiers, suspicious filters, and other WP.org review blockers. Zero output = ready.

## Manual Checks

1. Unzip the free ZIP and confirm no `premium/` directory exists
2. Search all PHP files for the word "premium" — zero matches expected
3. Run Plugin Check (official WP.org checker) on a clean install
4. Verify `readme.txt` describes only free-version behaviour
5. Confirm `uninstall.php` only deletes free-version options

## WordPress.org Submission

1. Create a clean WordPress install
2. Install and activate the free ZIP
3. Run Plugin Check
4. Upload via WordPress.org plugin submission form
