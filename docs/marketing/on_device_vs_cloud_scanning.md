# On-Device vs Cloud AST Scanning — Architecture Decision

The AST taint analysis engine (Phase 0b) can run in two places:

| Location | Model | Protects |
|----------|-------|----------|
| **On-device** | Go/Python binary shipped with the plugin, executed via subprocess | Site privacy, offline capability, WordPress.org compliance |
| **Cloud API** | Plugin sends plugin source code to a cloud endpoint for analysis | IP/algorithm secrecy, easier updates, centralized tuning |

This document evaluates the tradeoff. The current Phase 0b plan assumes on-device
execution. This document exists to make that choice explicit and documented.

---

## Comparison

| Dimension | On-Device | Cloud API |
|-----------|-----------|-----------|
| **IP protection** | ❌ Engine binary can be reverse-engineered; rules are visible on disk | ✅ Engine is server-side black box; rules never leave the cloud |
| **Privacy** | ✅ Code never leaves the server | ❌ Must upload plugin source code to cloud |
| **Offline capability** | ✅ Full functionality without internet | ❌ Requires internet; no scan without connectivity |
| **Scan speed per plugin** | ✅ 10-60s (CPU-bound, local) | ❌ 30-120s (upload + queuing + analysis + response) |
| **Batch scan (20 plugins)** | ✅ 2-5 min (parallel local execution) | ❌ 10-40 min (serial or limited parallel, network bound) |
| **WordPress.org compliance** | ✅ No external requests = no policy issues | ❌ Must declare all data sent externally; requires explicit user consent |
| **Update frequency** | ❌ Binary updated with plugin releases | ✅ Rules improved server-side instantly without plugin update |
| **Operation cost** | ✅ Free (user's CPU) | ❌ Cloud compute per scan (scales with installs) |
| **False positive tuning** | ❌ Users wait for plugin update | ✅ Centralized model improves continuously without user action |
| **Browser extension / mobile possibility** | ❌ Can't run PHP/Go locally | ✅ Any client can call the API |
| **Enterprise compliance (GDPR, HIPAA)** | ✅ Data stays in-site | ❌ May require DPA / data processing agreement |
| **Auditability** | ✅ Open source; users can verify what the scanner does | ❌ Black box; users must trust the cloud |
| **Competitive moat durability** | ❌ Rules visible in repo → competitors copy patterns | ✅ Engine is opaque → harder to replicate methodology |

---

## How Competitors Handle This

| Product | Approach | Why |
|---------|----------|-----|
| **Semgrep** | Fully local CLI | Open-source tool; no cloud dependency by design |
| **wp-taint-scan** | Fully local Go binary | Designed for offline research; web UI is local-only |
| **PluginHunter** | Fully local Python CLI | Same research-tool heritage |
| **FireWP** | Cloud SAST (proprietary) | Commercial SaaS; IP protection is their moat |
| **Sajjetti Audit** | Local regex + optional cloud AI | Privacy-first by default; AI optional (user opt-in) |
| **CheckWP** | Fully local | Offline malware scanner |
| **Patchstack** | Cloud API for CVE matching only | Never handles source code; just plugin slugs + versions |

The dominant pattern for open-source tools: **local execution**. The dominant
pattern for commercial products: **cloud processing** (IP protection, easier
monetization).

---

## Risk Analysis: IP Theft via On-Device Engine

If the AST engine ships on-device (as a Go/Python binary), a determined competitor
can:

1. **Extract the rules.** Semgrep rules are YAML files; wp-taint-scan rules are
   embedded in Go binary but extractable. Even with obfuscation, static analysis
   rules can be recovered.
2. **Reverse-engineer the taint model.** How sanitizers interact with sinks, how
   capability tiers map to severity — all encoded in the binary.
3. **Rebundle as their own product.** Package the engine behind their own
   WordPress plugin with a different UI. This is legal (GPL plugin) though
   unlikely to succeed as a business (no moat beyond the engine).

**Mitigation levers:**

- Ship a minimal client that proxies to a cloud API for premium users. Free tier
  is local; premium tier is cloud with the full ruleset.
- Split the rule set: community rules (local, visible) + curated rules (cloud,
  opaque). Free scan uses community rules; premium scan adds cloud-only rules.
- Use WASM or compiled-to-native binary rather than Python/JS to increase reverse
  engineering cost (though not prevent it).
- Accept that in open source, the IP is the data (stability DB, fleet telemetry,
  curated CVE database), not the scanning engine. The engine is table stakes.

---

## Risk Analysis: Privacy via Cloud Scanning

If the engine runs in the cloud, the plugin must send every plugin's PHP source
code to an external server. This triggers:

1. **WordPress.org plugin guidelines.** Any plugin that sends data off-site must:
   - Declare it in the plugin description
   - Obtain explicit user consent (checkbox, not buried in terms)
   - Provide a way to opt out while retaining core functionality
   - Encrypt all data in transit (HTTPS)
   - Disclose exactly what data is sent and how it's used

2. **Enterprise compliance.** Sending plugin source code to a third-party cloud
   is a non-starter for:
   - Government sites (classified or sensitive code)
   - Healthcare (PHI embedded in custom plugins)
   - Finance (proprietary payment logic in plugins)
   - Agencies with client IP in custom-built plugins

3. **User trust.** The WordPress security market has been burned by plugins that
   exfiltrate data under the guise of security scanning (see: the 2024 Wordfence
   data collection controversy). Even with disclosure, some users will refuse.

**Mitigation levers:**

- Make cloud scanning opt-in, not default. Default path is local AST. Cloud
  scanning is a premium upgrade with explicit consent.
- Send only AST-level data (function calls, variables, control flow) rather than
  raw source code. This is still useful for analysis but reduces legal surface
  area. Requires building the AST extraction step on-device and only sending the
  parsed tree.
- Offer a self-hosted cloud option (Docker image of the analysis engine for the
  user's own infrastructure). Enterprise customers run their own instance.
- Use Supabase Edge Functions with per-request auth and no persistent storage
  of source code. "Your code is analyzed in memory and discarded."

---

## The Split-Tier Approach (Recommended)

The pragmatic path is neither fully on-device nor fully cloud — it's a split
that aligns with the existing free/premium model:

```
Free Tier (Local AST)
├── Engine: on-device Go/Python binary
├── Rules: community-maintained, visible in repo
├── Detection: XSS, SQLi, missing auth (core rule set)
├── Privacy: zero external requests
├── Speed: fast (no network), no queue
└── IP protection: low (rules are public)

Premium Tier (Cloud AST)
├── Engine: Supabase Edge Function (or dedicated worker)
├── Rules: curated + proprietary, updated server-side
├── Detection: core rules + advanced (IDOR, RCE, business logic)
├── Privacy: explicit opt-in, HTTPS, no persistent storage
├── Speed: slower (upload + queue + response), ~2x per plugin
├── IP protection: high (engine is opaque)
└── Extra benefits: LLM triage, zero-day alerting, version diff
```

This gives the user a choice:
- **Free users** get meaningful local AST detection with no privacy concerns.
- **Premium users** opt into cloud analysis for deeper detection and ongoing
  rule improvements without waiting for plugin updates.
- **Enterprise users** who cannot send code off-site get the full rule set
  via a self-hosted cloud image.

---

## What This Changes for the Phase 0b Architecture

If the split-tier approach is adopted:

1. **On-device engine is still built first** (free tier). Same Semgrep /
   wp-taint-scan integration planned for Phase 0b. The local engine is the
   foundation.

2. **Cloud endpoint is a Phase 1b addition** (premium tier). Build a Supabase
   Edge Function (or Cloudflare Worker) that accepts AST data or source code
   and runs the full rule set server-side. Results are signed with Ed25519
   (same as patch distribution).

3. **Local rules are a subset of cloud rules.** The community ruleset is a
   curated subset of the full ruleset. Premium users get the full set, which
   includes rules that are too noisy for local execution without a centralized
   tuning feedback loop.

4. **Privacy disclosure is added to the plugin description and first-run
   wizard.** "Local scanning never sends your code anywhere. Cloud scanning
   (premium) sends plugin source code to our servers for deeper analysis.
   You can enable or disable it at any time."

---

## Summary Decision Matrix

| Factor | Weight | On-Device | Cloud | Winner |
|--------|--------|-----------|-------|--------|
| IP protection | High for business | 2/10 | 9/10 | ☁️ Cloud |
| User privacy | High for adoption | 10/10 | 3/10 | 💻 On-device |
| WordPress.org compliance | Critical | 10/10 | 6/10 (needs disclosure) | 💻 On-device |
| Scan speed | Medium | 9/10 | 5/10 | 💻 On-device |
| Rule update velocity | Medium | 3/10 | 10/10 | ☁️ Cloud |
| False positive tuning | Medium | 4/10 | 9/10 | ☁️ Cloud |
| Operational cost | High for sustainability | 10/10 | 4/10 | 💻 On-device |
| Enterprise eligibility | High for revenue | 8/10 (self-hosted option) | 4/10 (needs DPA) | 💻 On-device (with self-hosted cloud option) |
| Offline support | Low (WP sites are online) | 10/10 | 2/10 | 💻 On-device |

**Net recommendation:** On-device first (Phase 0b as planned), cloud analysis as
a premium upsell with explicit opt-in consent. Never make cloud the default path.
The privacy cost of cloud scanning is too high for the free tier, and the IP
protection benefit is only valuable once you have premium users to protect it for.
