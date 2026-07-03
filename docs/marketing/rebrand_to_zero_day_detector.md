# Rebrand Consideration: "Zero Day Detector"

## Why This Is Worth Discussing

The current name — **"WP Insecure Dependency Scanner"** — has three problems that
Phase 0b (AST scanning) makes urgent to fix:

1. **It describes only Layer 1.** The name says "dependency scanner" but the
   product now does CVE DB matching + AST taint analysis + fleet-wide supply-chain
   detection. "Dependency scanner" undersells everything beyond Composer packages.

2. **It sounds like a CLI tool, not a WordPress plugin.** "Scanner" implies a
   batch tool you run and forget, not a continuously operating security agent.

3. **"Insecure" is a negative brand anchor.** The name frames the product around
   the problem, not the solution. Security plugins that name themselves after
   threats (insecure, vulnerable, malware) compete on fear rather than value.

---

## What "Zero Day Detector" Communicates

| Signal | What It Says |
|--------|-------------|
| **"Zero Day"** | Finds vulnerabilities no CVE database knows about yet. Implies sophistication, proactive stance, unique capability. |
| **"Detector"** | Continuous monitoring, not a one-off scan. Active defensive posture. |
| **Domain specificity** | The name itself doesn't say "WordPress" — works for the eventual multi-CMS expansion. |
| **Boldness** | Makes a claim no other WP security plugin can make. Instantly differentiates from Patchstack, Wordfence, Jetpack Protect. |

**The one-sentence pitch writes itself:**
> The first WordPress plugin that detects zero-day vulnerabilities in your plugins
> by reading the source code — not just checking a database of known bugs.

No competitor can say this. Patchstack detects known CVEs. Wordfence detects
malware patterns. WPScan detects version mismatches. None detect vulnerabilities
the CVE databases don't know about.

---

## Current Name vs "Zero Day Detector"

| Dimension | Current ("WP Insecure Dependency Scanner") | Proposed ("Zero Day Detector") |
|-----------|-------------------------------------------|-------------------------------|
| Memorability | Generic, forgettable | Distinctive, sticky |
| What it does | "Scans dependencies" | "Detects zero-days" |
| Competitor differentiation | Sounds like every other scanner | Unique claim |
| SEO competition | Crowded ("wp scanner", "dependency scanner") | Unique phrase, easier to rank |
| WordPress.org discoverability | Lost among "WP security" plugins | Stands out immediately |
| Scope accuracy | Only describes Layer 1 | Covers Layers 1-3 |
| New-user expectations | "Oh, another scanner" | "How does it detect zero-days?" |
| Aging | Sounds dated | Forward-looking |

---

## The Risks

| Risk | Likelihood | Mitigation |
|------|-----------|------------|
| **"Zero day" is technically imprecise.** AST findings aren't confirmed zero-days — they're potential vulnerabilities requiring triage. Some are false positives. Calling every finding a "zero day" overpromises. | High | Subtitle clarifies: "Finds potential zero-day vulnerabilities in your plugins — before they're in any CVE database." UI distinguishes "Known CVEs" from "AST Detected" findings. Never call individual findings "zero days" in the UI. |
| **Perceived as hype/buzzword.** "Zero day" is overused in marketing. Security professionals may roll their eyes. | Medium | Back it with the three-layer architecture document. The claim is defensible — no other WP plugin does AST taint analysis. Let the open-source code prove the claim. |
| **WordPress.org slug collision.** `zero-day-detector` may be taken or violate naming guidelines. | Low | Check availability. Alternatives: `code-taint-scanner`, `wp-code-analyzer`, `vuln-forge`. |
| **Existing users lose recognition.** Current users searching for "insecure dependency scanner" won't find the new name. | Medium | Keep old slug as a redirect/alias. Post migration notice in the old plugin page. Keep the text domain (`wp-insecure-dependency-scanner`) unchanged to preserve translations. |
| **Legal risk if a zero-day is missed.** If the plugin misses a vulnerability that later becomes a CVE, "Zero Day Detector" sounds like a false guarantee. | Medium | Never claim "detects all zero-days". Always use qualified language: "detects potential zero-day vulnerabilities." Include a transparent methodology page that explains what it can and cannot find. |
| **"Zero day" has a specific security community meaning.** It means "vendor is unaware." An AST finding in plugin code discovered by a scanner isn't a zero-day in the traditional sense — the vendor may be aware and working on a fix. | Medium | Use "zero-day" in the brand name but "pre-CVE vulnerabilities" or "undisclosed vulnerabilities" in technical documentation. The brand name sets the vibe; the docs set the expectations. |

---

## What the Name Change Would Look Like

### Plugin header

```php
/**
 * Plugin Name: Zero Day Detector
 * Plugin URI:  https://github.com/adrianmikula/WPInsecureDependencyScanner
 * Description: Finds zero-day vulnerabilities in your WordPress plugins by scanning
 *              source code for unsafe patterns — before any CVE database knows about them.
 *              Also checks known CVEs across WPScan, Patchstack, and NVD databases.
 * Version:     2.0.0
 * ...
 * Text Domain: wp-insecure-dependency-scanner   // unchanged for i18n
 */
```

### WordPress.org slug

- **Current:** `wp-insecure-dependency-scanner`
- **Proposed:** `zero-day-detector`
- **Migration:** Add a redirect notice pointing to the new slug. Keep old slug active
  for one release cycle with a banner: "This plugin has moved to Zero Day Detector."

### Repository name

- Keep `WPInsecureDependencyScanner` as the GitHub repo name (changing it breaks
  all existing links, CI, and contributor references). Update the README description.

### Tagline options

| Option | Vibe |
|--------|------|
| "The first WordPress plugin that detects zero-days, not just known CVEs." | Bold, direct |
| "Source code analysis for WordPress — finds vulnerabilities no CVE database knows about." | Technical, descriptive |
| "Known CVEs. Zero-day code flaws. Supply-chain backdoors. One plugin." | Lists the three layers |
| "Patchstack tells you which plugins have known bugs. We find the rest." | Competitive jab |

### Description (WordPress.org readme)

```
=== Zero Day Detector ===
Contributors: adrianm
Tags: security, vulnerability, scanner, zero-day, cve, wordpress security
Requires at least: 5.8
Tested up to: 6.7
Stable tag: 2.0.0
Requires PHP: 7.4
License: GPLv2 or later

Zero Day Detector finds vulnerabilities in your WordPress plugins that no CVE
database knows about yet — by reading the source code, not just checking a version
number. It also checks every plugin against WPScan, Patchstack, and NVD databases
for known CVEs.

== Description ==

= Three detection layers, one plugin =

1. **Known CVEs** — Matches every installed plugin against WPScan, Patchstack, and
   NVD databases. Same detection Patchstack and WPScan users rely on.

2. **Zero-day code flaws** — AST taint analysis traces untrusted user input through
   your plugins' PHP source code to find XSS, SQL injection, privilege escalation,
   and CSRF vulnerabilities that no CVE database has ever seen.

3. **Supply-chain backdoors** — Filesystem-vs-API reconciliation catches self-hiding
   plugins. CDN hash consensus detects tampered external scripts.
```

---

## Alternatives Worth Considering

| Name | Pros | Cons |
|------|------|------|
| **Zero Day Detector** | Bold, differentiated, accurate for Layer 2 | "Zero day" precision risk; buzzword perception |
| **WP Code Sentinel** | Professional, implies continuous monitoring | Less specific; "Sentinel" is generic |
| **VulnForge** | Distinctive, brandable | Made-up name; zero recognition |
| **TaintShield** | Technical, describes the method | "Taint" is jargon; unfamiliar to WP users |
| **LayerShield** | Plays on "three layers" | Too abstract; what does it protect? |
| **Keep current name** | Zero migration cost; existing recognition | Undersells the product; generic and forgettable |
| **Current name + subtitle** | Lowest friction | Still anchors on "insecure"; still sounds limited |

A compromise path: **keep the plugin name but rebrand the project/freemium tier.**
The free WordPress.org plugin stays "WP Insecure Dependency Scanner" (known slug,
existing users). The premium tier rebrands as "Zero Day Detector" with its own
landing page and marketing materials. This avoids WordPress.org migration hassle
while capturing the bold positioning for new users discovering the premium product.

---

## Recommendation

**Rebrand to "Zero Day Detector" for v2.0.0 (coinciding with Phase 0b release).**

Rationale:
- Phase 0b is the inflection point where the product genuinely offers something
  no other WordPress plugin does — the name should reflect that leap
- The current name is a liability for the product's actual scope
- v2.0.0 is the natural break point for a name change (breaking changes expected)
- The claim is defensible: no other WordPress plugin on the .org repository does
  AST-level taint analysis on-device
- The three-layer architecture makes the "zero day" claim concrete rather than
  hand-wavy

Mitigations:
- Keep the text domain unchanged (no translation breakage)
- Keep GitHub repo name unchanged (all existing links stay valid)
- Add "potential" qualifiers in technical documentation
- Ship a transparent methodology page explaining what the scanner can and cannot find
- Never claim "detects all zero-days" — always qualify by Layer
- Keep old WordPress.org slug active for one release cycle with migration notice
