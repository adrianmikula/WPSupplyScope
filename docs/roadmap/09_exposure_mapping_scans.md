---
# 9. Exposure Mapping Scans
> **MVP Priority:** Optional (Competitive & Compliance)  
> **Depends on:** #2, #4  
>  
> Remote scan, compliance reports, MSP deliverable. Differentiated SMB-legible output vs Patchstack.
---


## What Patchstack actually does

Patchstack's core architecture is a **WordPress plugin (agent) + cloud WAF rules engine**. The flow is:

1. You install their plugin on the WordPress site
2. Their plugin phones home to their cloud, pulls down virtual patch rules keyed to CVEs
3. Rules execute at PHP runtime — they hook into WordPress's execution flow and block exploit patterns *in-process*, before vulnerable code can be triggered
4. Their research team (and bug bounty program) discovers vulns, writes the virtual patch rule, and pushes it to all protected sites — often before the plugin author has even published a fix

Their moat is the **rule authorship pipeline**: they find the vuln, they write the WAF rule, they deploy it in hours. They found or registered 52% of all WordPress CVEs in 2024 — so they're deeply embedded in the vulnerability discovery side, not just the remediation side.

## How your architecture differs

| Dimension | Patchstack | Your concept |
|---|---|---|
| Primary mechanism | Runtime WAF (blocks exploitation) | Static analysis (surfaces exposure) |
| Agent required | Yes — plugin must be installed | No for free tier (remote scan) |
| What it finds | Known CVEs with a written rule | CVEs in bundled deps, including ones with no rule yet |
| When it acts | At exploit attempt | At scan time, before exploitation |
| Premium plugin visibility | Blind (can't inspect files) | Also blind remotely; needs agent for full coverage |
| Go-to-market | Developers, agencies | SMBs, MSPs, insurers |
| Bundled `vendor/` analysis | No | Yes — your differentiator |
| Continuous protection | Yes (active blocking) | No (reporting + alerting only) |

## The honest structural difference

Patchstack is a **shield** — it assumes vulnerable code is present and blocks exploitation at runtime. Your concept is a **audit + exposure map** — it tells you what's vulnerable before (or instead of) deploying a shield.

These are actually complementary rather than directly competing. A site that gets your report and sees "WooCommerce is shipping Guzzle 6.5.2 with CVE-2025-XXXX" needs *something* to protect them while they wait for WooCommerce to release an update. Patchstack is the natural answer to that. Which means:

- You're competing with Patchstack for the "security visibility" budget
- But you could also **refer into Patchstack** (or white-label their protection layer) as the remediation step after your scan surfaces the finding

## Where you're genuinely differentiated

Three things your architecture does that Patchstack doesn't:

**1. Agentless remote scan.** No plugin installation required for the free tier. This is a massive acquisition advantage — you can scan any site from a URL, including sites you don't manage. Patchstack requires install access. For MSPs doing prospect assessments or insurers doing pre-bind checks, agentless is critical.

**2. Bundled dependency visibility as a first-class finding.** Patchstack's virtual patches cover known CVEs, but their product UI doesn't surface "your plugin is shipping a vulnerable version of library X" as a distinct, named finding. They protect against it silently. Your product makes it *visible and explainable* — which matters for compliance reporting, cyber insurance applications, and client-facing audit deliverables.

**3. SMB-legible output.** Patchstack's interface is built for developers. Your opportunity is a report format that a business owner, accountant, or insurance broker can read and act on without a PHP developer in the room.

## The risk of this framing

The weakness is that **visibility without remediation has a ceiling on value.** At some point an SMB or MSP asks "okay, now what do I do?" and if your answer is "update the plugin and hope the author has re-bundled the dep" or "install Patchstack," you've partially given away the premium value.

The stickiest version of your product eventually needs either a remediation action (agent that deploys virtual patches) or a strong integration/referral story with something that does. That's a later-stage decision, but worth knowing it's the architectural fork you'll eventually hit.