# Three-Layer Detection Stack — Competitive Positioning

With Phase 0b (AST scanning) added to the existing CVE database + fleet-wide detection
pipeline, the scanner occupies a unique position in the WordPress security landscape:
**no other WordPress plugin spans all three detection layers.**

Together with **Phase 12 (Patch Velocity API)**, the product also answers the
"how fast do vendors respond" question that no competitor can — see
`docs/roadmap/12_patch_velocity_api.md`.

---

## The Three Layers

```
Layer 1: Known CVE Database Matching
├── What: Matches plugin slugs + versions against WPScan/Patchstack/NVD
├── Finds: Published, disclosed vulnerabilities with CVE IDs
├── Competitors: Patchstack, WPScan, Wordfence, Jetpack Protect
└── Limitation: Blind to zero-days and unpublished vulns

Layer 2: AST Taint Analysis (Phase 0b) ◄── NEW
├── What: Parses plugin source code into AST, traces tainted user input
│          ($_GET, $_POST) to dangerous sinks (echo, $wpdb->query, eval)
│          without sanitization
├── Finds: Zero-day XSS, SQLi, CSRF, privilege escalation, auth bypass
├── Competitors (indirect): wp-taint-scan, Semgrep, PluginHunter, FireWP
└── Limitation: Cannot detect business-logic flaws, needs manual triage

Layer 3: Fleet-Wide & Ecosystem Detection (Phases 8-11)
├── What: Filesystem-vs-API reconciliation, script-to-plugin attribution,
│          CDN hash consensus, ownership-transfer monitoring, IOC signatures
├── Finds: Self-hiding backdoors, CDN supply-chain tampering, stealth
│          plugin acquisitions that turn malicious post-install
├── Competitors: None (these techniques are unique to this product)
└── Limitation: Requires fleet scale for hash consensus signals
```

No competitor operates across all three layers:

| Product | Layer 1 (CVE DB) | Layer 2 (AST) | Layer 3 (Fleet) |
|---------|:-:|:-:|:-:|
| **This product** | ✅ | ✅ Phase 0b | ✅ Phases 8-11 |
| Patchstack | ✅ | ❌ | ❌ |
| WPScan CLI | ✅ | ❌ | ❌ |
| Wordfence | ✅ | ❌ | ❌ |
| Jetpack Protect | ✅ | ❌ | ❌ |
| wp-taint-scan | ❌ | ✅ | ❌ |
| Semgrep + WP rules | ❌ | ✅ | ❌ |
| PluginHunter | ❌ | ✅ | ❌ |
| FireWP | ✅ | ✅ | ❌ |
| Sajjetti – AI Audit | ❌ | ⚠️ Regex only | ❌ |
| PreFlight Scanner | ❌ | ❌ (regex only) | ❌ |
| Aegisify Audit | ✅ | ⚠️ Partial | ❌ |

---

## The Gap This Fills

Before Phase 0b, the scanner was a Layer-1-only product — a "known CVE checker" that
competed directly with Patchstack, WPScan, and Wordfence on their own terms. That's a
crowded market where the incumbent (Patchstack) has a 14,000-rule head start and the
free alternative (WPScan API) costs nothing for basic use.

With Phase 0b, the scanner becomes the **first WordPress plugin that ships AST-level
taint analysis on-device** — detecting vulnerabilities the CVE databases don't know
about yet. This shifts the competitive axis:

| Before Phase 0b | After Phase 0b |
|-----------------|----------------|
| "We check if your plugins have known CVEs" | "We find vulnerabilities in your plugins, even if no CVE exists" |
| Competes with Patchstack on CVE coverage | Competes on detection methodology (DB vs source code) |
| Reactive: only finds published vulnerabilities | Proactive: finds zero-days before disclosure |
| Users must wait for CVE to be filed | Users get findings on Day 0 of install |

---

## Competitive Quadrant (Updated)

```
                         Reactive (CVE only)          Proactive (Source code)
                         ────────────────────         ────────────────────────

On-device                Patchstack                     This product ◄──
(WP plugin)              Wordfence                       (Layers 1 + 2 + 3)
                         Jetpack Protect
                         10up WP-CLI scanner
                         Sajjetti (regex, not AST)

External                 WPScan CLI                    wp-taint-scan
(CLI / SaaS)             Aegisify (SaaS)               Semgrep + WP rules
                                                     PluginHunter
                                                     FireWP (SaaS)
```

**Top-right quadrant: on-device + proactive source analysis.** This product is the
sole occupant. Every other on-device plugin either matches CVEs only (Patchstack)
or uses regex patterns without AST (Sajjetti, PreFlight).

---

## Updated Position Against Each Competitor

### vs Patchstack

| Dimension | This Product | Patchstack |
|-----------|-------------|------------|
| CVE database matching | ✅ (WPScan/Patchstack API) | ✅ (proprietary DB) |
| AST taint analysis | ✅ Phase 0b | ❌ |
| Virtual patching (WAF) | ❌ (intentional) | ✅ RapidMitigate |
| Auto-patching | ✅ Phases 1-5 | ✅ (premium only) |
| Plugin ownership monitoring | ✅ Phase 11 | ❌ |
| CDN script hash consensus | ✅ Phase 9 | ❌ |
| On-device (no cloud dependency) | ✅ (Layers 1-2 work offline) | ❌ (requires API) |
| Post-breach blast radius reduction | ✅ (patches dependencies) | ❌ (WAF only) |

**Narrative:** Patchstack is the best "known vuln database + WAF" product. This
product adds what Patchstack cannot: source-code analysis for zero-days, fleet-wide
supply-chain detection, and dependency patching that reduces post-breach lateral
movement. These are complementary — a site should ideally run both.

### vs wp-taint-scan

| Dimension | This Product | wp-taint-scan |
|-----------|-------------|---------------|
| AST taint engine | ✅ (embeddable) | ✅ (Go native) |
| WordPress-aware (cap tiers, nonce model) | ✅ Planned | ✅ Built-in |
| Delivered as WordPress plugin | ✅ | ❌ CLI + web app only |
| CVE database integration | ✅ (Layers 1 + 3) | ❌ |
| Auto-patching pipeline | ✅ Phases 1-5 | ❌ |
| Free tier | ✅ Full AST + CVE scan | ✅ Open source |

**Relationship:** Complementary. wp-taint-scan is the best standalone AST engine
for WordPress vulnerability research. The most pragmatic implementation path for
Phase 0b is to embed wp-taint-scan as the analysis engine — it ships as a static
Go binary with no runtime dependencies, produces JSON output, and is already
WordPress-aware. This avoids rebuilding the engine from scratch.

### vs FireWP

| Dimension | This Product | FireWP |
|-----------|-------------|--------|
| AST taint analysis | ✅ Phase 0b | ✅ Proprietary SAST |
| Pre-CVE detection | ✅ | ✅ |
| Delivered as WordPress plugin | ✅ | ❌ SaaS only |
| No external API dependency | ✅ (AST + CVE work offline) | ❌ (SaaS) |
| Auto-patching | ✅ Phases 1-5 | ❌ |
| Cost | Free (Open Source) | Paid SaaS subscription |

**Narrative:** FireWP is the closest commercial competitor — both do pre-CVE
detection via source-code analysis. The key differences: this product runs entirely
on-device (FireWP sends code to their cloud), is free and open source, and
integrates with an auto-patching pipeline. FireWP's advantage is their proprietary
SAST engine maturity and their existing subscriber base.

### vs Sajjetti / PreFlight

Both are pattern-match-only (regex, no AST). Phase 0b's taint analysis is a
genuinely different detection methodology — it finds cross-function data flows
that no pattern-matching approach can see. Sajjetti's AI add-on is a differentiator
for them; Phase 0b should offer its own LLM triage path (user-brings-key) to
match.

### vs WPScan CLI

WPScan is external (black-box fingerprinting), not on-device. It detects plugin
versions by probing the live site, then matches against their CVE database. It
cannot audit source code. This product is not a WPScan replacement — it's an
on-device complement that detects what an external scanner cannot: the code
itself, not just the version number.

---

## How This Changes the Go-to-Market Message

**Old message (Layer 1 only):**
> Scan your WordPress plugins for known security vulnerabilities.

**New message (Layers 1 + 2 + 3):**
> The only WordPress plugin that finds known CVEs AND zero-day vulnerabilities
> in your plugins — by reading the source code, not just checking a database.

**For technically literate buyers:**
> Three detection layers no single competitor covers:
> 1. **Known CVEs** — against WPScan/Patchstack/NVD databases
> 2. **Zero-day code flaws** — AST taint analysis traces unsafe user-input-to-sink
>    flows that no CVE database knows about
> 3. **Supply-chain compromises** — filesystem/API divergence and CDN hash
>    consensus catch backdoors and tampered scripts

**For MSPs:**
> Patchstack tells you which plugins have known bugs. We tell you which plugins
> have *code that looks like a bug waiting to happen* — before the CVE is filed.

**One-liner:**
> Scans plugins for known CVEs. Reads source code to find ones that aren't
> known yet. Only plugin that does both.

---

## Risks to This Positioning

1. **wp-taint-scan packages itself as a WordPress plugin.** They have the engine
   and the WordPress-awareness model. Wrapping it in a WordPress plugin is
   straightforward. Phase 0b's window to establish distribution is ~6-12 months.

2. **FireWP releases an on-device agent.** Their SaaS is established; an on-device
   WordPress plugin would be a natural extension. Their existing SAST engine is
   proprietary and mature.

3. **False-positive reputation.** If Phase 0b ships with high FP rates, the
   "zero-day detector" claim becomes "noisy false-positive generator" in practice.
   This is the single biggest execution risk.

4. **Patchstack acquires or builds AST capability.** They have the resources and
   distribution. Their CVE database + AST analysis would be a formidable
   combination. The defence is the fleet-wide supply-chain detection (Layer 3),
   which Patchstack is structurally less positioned to build (they operate as a
   cloud API, not an on-device agent with filesystem access).

---

## Net Position

The defensible ground is the **combination** of all three layers — no competitor
spans CVE database matching, on-device AST taint analysis, and fleet-wide
ecosystem detection. Any single layer can be replicated; the integration of all
three in a single WordPress plugin, feeding into an auto-patching pipeline with
stability telemetry, cannot be quickly reproduced.
