

---
# 6. Auto Plugin CVE Patching (Premium Cron)
> **MVP Priority:** Secondary (Premium Feature)  
> **Depends on:** #2, #4, #5  
>  
> Continuous hourly patch application via wp_cron. The premium conversion feature. Severity gates, schedule windows, canary %, soak timers. Requires stable deployment pipeline first.
---




Now you're describing a genuinely different product. Let me think through what that actually means architecturally and competitively.

## What you're now building

A **patch deployment agent** that:
- Runs hourly on the WordPress site
- Pulls CVE intelligence from your cloud
- Applies surgical file-level patches to bundled `vendor/` dependencies inside other plugins
- Does this continuously, not just at scan time

That's meaningfully different from both Patchstack (WAF rules, not file patching) and from anything else in the market. You'd actually be **modifying files inside other plugins** — which is the thing everyone else decided was too hard or too risky.

## The complementary plugin angle

The "easy addition to competitor plugins" framing is smart. The pitch to a site already running Wordfence or Sucuri is:

> "Wordfence protects you from known exploits. It can't fix the vulnerable file inside WooCommerce's vendor directory. We can. Install this alongside what you already have."

That's a zero-conflict value proposition — you're not asking them to rip out their existing security stack. You're filling the gap their current tool explicitly cannot fill. Wordfence's own documentation admits it doesn't patch plugin internals. That's your opening line.

## The hard architectural problems

This is where I want to be direct with you, because the idea is strong but the execution has some genuinely difficult problems that will determine whether this is a product or a liability.

**1. File patching is destructive if wrong**

When you patch a file inside `wp-content/plugins/woocommerce/vendor/guzzlehttp/guzzle/src/Client.php`, you are modifying a file the plugin author owns. When WooCommerce next updates, that file gets overwritten — your patch is silently gone. Worse, if your patch is incorrect or introduces a regression, you've broken a production site at 3am. The rollback story has to be airtight before the patching story is credible.

Minimum viable safety model:
- Hash the target file before patching, store it
- Apply patch as a diff, not a file replacement
- Verify hash of result matches expected post-patch state
- On plugin update detection, re-evaluate and re-apply if needed
- One-click rollback to pre-patch state from your dashboard

**2. You need a patch authorship pipeline**

Where do the patches come from? This is Patchstack's actual moat — they have a team and a bug bounty program writing virtual patch rules. You'd need an equivalent for file-level patches:
- Monitor OSV.dev, WPScan DB, Packagist security advisories for new CVEs affecting commonly bundled libraries
- For each CVE, identify the minimal file change that closes the vulnerability
- Test that patch against the specific bundled version (not just the upstream fix)
- Ship it via your cloud to all agent installs

This is a research and QA operation, not just an engineering one. You could partially automate it — pull the upstream fix commit from the library's GitHub, generate a diff, validate it applies cleanly — but human review before shipping to production sites is non-negotiable.

**3. Priority can be derived from real-world usage data already flowing**

The hourly plugin poll sends `packages` (plugin + version) and `wp_version` to the cloud on every cycle. By incrementing anonymised daily counters keyed to `(wp_version, plugin_slug, plugin_version)`, we build an accurate picture of the current install base without asking sites to opt in. When a CVE arrives, the cloud immediately knows which installed versions dominate the fleet — so patch generation and publishing effort goes first to the combinations with the highest footprint. The remaining low-popularity versions are handled later, or on-demand when an individual site reports them. This means a single CVE patch can protect the majority of users within hours, while we test and validate coverage for uncommon versions separately.

**4. WordPress.org plugin policy**

Gravity Forms, WP Rocket, ACF Pro, Elementor Pro — all distributed outside wordpress.org. Your agent running on the site *can* inspect their files (it has filesystem access), which gives you something your remote scanner doesn't. But generating and validating patches for these requires downloading them, which requires licenses. You'll need a strategy for this — either a separate licensed copy for your research pipeline, or a community reporting model where agent installs report bundled package manifests back to your cloud.

**4. WordPress.org plugin policy**

A plugin that modifies files inside other plugins will face scrutiny from the .org review team. This isn't fatal — security plugins get exceptions — but you'd likely need to:
- Be very explicit in your plugin description about what you're doing and why
- Possibly distribute outside .org (direct download or your own update server) to avoid policy friction
- Frame it clearly as security patching, not arbitrary file modification

## The business model this enables

If you pull this off, the model becomes very clean:

**Free:** Agentless remote scan, plugin-level CVE report, bundled dep exposure summary. No patch deployment.

**Premium (agent installed):** Hourly patch deployment, rollback console, new CVE alerting with auto-patch ETA, MSP multi-site dashboard, compliance-ready PDF report.

The agent install is the conversion event. Once it's on a site, churn is very low — removing it means losing continuous protection, and the MSP managing 50 sites isn't going to do that manually.

**MSP pricing** is the natural ceiling: per-site monthly fee billed to the MSP at a rate they mark up to their clients. $5-15/site/month is defensible given what Patchstack and Wordfence Premium charge, and your differentiated finding type (bundled deps) justifies the addition rather than replacement.

## What I'd build first

Not the full patch deployment engine. The sequencing that de-risks this:

1. **Agent that reports, doesn't patch** — install the plugin, it phones home with the full `installed.json` manifest from every plugin on the site. Your cloud generates the exposure report. This validates the agent install funnel and the data pipeline without any file modification risk.

2. **Patch one library, one CVE, one plugin** — pick the highest-install-count plugin with a well-understood bundled dep CVE (WooCommerce + Guzzle is the obvious candidate). Build the full patch/verify/rollback flow for just that case. Ship it to beta users. Learn what breaks.

3. **Generalise the pipeline** — once the single-case flow is solid, the patch authorship and deployment pipeline can scale to cover the long tail.

That sequencing means you have a sellable product (the reporting agent) before you've built the riskiest part (the file patching), and you validate MSP willingness to pay before you've sunk months into the patch engine.