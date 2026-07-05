# ADR: Stratify velocity score data source — GitHub Advisory + Releases

## Status

Accepted

## Context

The velocity score (`WPIDS_Patch_Velocity`) calculates time-to-patch per plugin by
comparing **CVE published date** → **fixed version release date**.

Current data sources:
- `vuln['published']` and `fixed` from `api.osv.dev` (feeds CVE + fixed version).
- Fixed version release timestamp from `api.wordpress.org/plugins/info/1.0/{slug}`.

Issues observed with the current approach:
1. `api.wordpress.org/plugins/info/1.0/` does not reliably expose release
   timestamps for all versions (older entries, trunk-only tags). Rate limiting
   also applies.
2. OSV `published` is the OSV publication date — not the authoritative CVE
   source. For most Composer/GitHub packages this is acceptable; for WordPress
   plugins directly, it is a proxy at best.
3. Each WordPress install calculates velocity independently. There is no fleet-wide
   aggregation.

Constraints for the improved source:
- ⛔ No bundled API key in the plugin.
- ⛔ No Supabase/cloud backend dependency.
- ✅ Should cover the majority of free, actively maintained WordPress plugins.

## Decision

Layer a **GitHub-native lookup** on top of the existing OSV/WordPress.org flow.
GitHub is the primary hosting platform for modern free WordPress plugins.

Primary path (GitHub):
1. `get_plugins()` → Plugin URI header → GitHub repo URL.
2. `https://api.github.com/repos/{owner}/{repo}/releases/tags/{version}` → exact
   release timestamp (`published_at`).
3. Optionally cross-reference GitHub Security Advisories 
   (`/advisories?ecosystem=Packagist`) to confirm `fixed_in` version and advisory
   publication date.

Fallback path (existing):
- OSV.dev `published` + `fixed` version + `api.wordpress.org` timestamp lookup.

Version timestamp resolution order:
```
GitHub Releases API match → WordPress.org API → null (record skipped)
```

Rate-limit behaviour:
- Unauthenticated GitHub API: 60 requests/hour per IP. Cache with a WordPress
  transient (`DAY_IN_SECONDS`) so repeated scans do not re-fetch the same tag.
- A single WordPress site typically scans a few dozen plugins; a tag lookup is
  needed only when a CVE with a new fixed version is observed, not on every
  scan.

## Consequences

### Positive
- Accurate release timestamps for GitHub-hosted plugins — the largest segment of
  free plugins.
- No secret distribution; works with unauthenticated requests.
- Coexists with the existing OSV/WordPress.org flow. Plugins without a GitHub
  repo still contribute to the score via the old path.

### Negative
- Rate limited to 60 req/hr unauthenticated. In practice this is acceptable because
  scan frequency is hourly at most and plugin sets per install are small.
- GitHub-hosted plugins whose releases are pushed via SVN mirror (not GitHub
  Releases) will miss. Coverage is reduced for remaining "SVN-only" plugins.
- Each install still calculates independently; fleet aggregation would require
  the Supabase path (deferred).

### Neutral
- `Plugin URI` parsing assumes a `github.com/owner/repo` URL slug. No attempt is
  made to derive the repo via the plugin slug against GitHub search — that would
  require authenticated GraphQL, which breaks the no-key constraint.

## References

- `free/includes/patch-velocity.php` — score calculator.
- `free/includes/cve-client.php` — OSV data provider.
- `scripts/lib/git.php` — existing unauthenticated GitHub API helpers.
