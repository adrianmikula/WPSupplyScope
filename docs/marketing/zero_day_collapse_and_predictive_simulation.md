# Zero Day Collapse / Attacker Singularity — Strategic Implications

A research document exploring the accelerating vulnerability-to-exploit timeline, what it means for our product positioning, and the case for investing in predictive threat simulation ("pre-crime" for software vulnerabilities).

Reference: [Zero Day Clock — The Collapse](https://zerodayclock.com/collapse)

---

## 1. What Is the Zero Day Collapse?

The median time-to-exploit (TTE) for disclosed vulnerabilities has followed an exponential decay curve:

| Year | Median TTE | Milestone |
|------|-----------|-----------|
| 2018 | 771 days | Defenders had years to patch |
| 2021 | 84 days | 9x compression in 3 years |
| 2023 | 6 days | 40% of exploited flaws were zero-days |
| 2024 | 4 hours | AI writes exploits at $8.80/ea, 87% success rate (Kang 2024) |
| 2025 | zero-day | Majority exploited before disclosure. Schneier/Adkins/Evron publish "Attacker Singularity" warning |
| 2026 | zero-day | Claude finds 500+ high-severity bugs surviving decades of human review. AI swarms find kernel bugs at $4/piece (Dinkin/Kraft) |

**The structural inversion:** The act of releasing a patch now accelerates exploitation. AI reverse-engineers the diff, generates a weaponised exploit within minutes, and attacks propagate before most organisations have even tested the patch. Monthly patch cycles are theatre.

The data fits an exponential decay curve. This is not a trend that stabilises. It is a collapse.

---

## 2. What This Means for Our Product Positioning

Our existing three-layer detection stack (CVE DB → AST taint analysis → fleet-wide ecosystem detection) is reactive at every layer — it detects *existing* threats. The collapse inverts the value proposition.

### 2.1 The "Known CVE" Layer Is Racing to Irrelevance

If the median TTE is zero-day today and trending toward pre-disclosure, then matching plugin versions against CVE databases finds threats *after the window for effective action has closed*. Layer 1 value prop ("we check if your plugins have known CVEs") is competing with a clock that reads zero.

**Positioning shift:** Layer 1 moves from primary value to compliance checkbox. "We also check known CVEs because auditors expect it" — not "this is how we keep you safe."

### 2.2 AST Taint Analysis Becomes the Floor, Not the Ceiling

Finding zero-day code flaws via source-code analysis is necessary but insufficient when AI can generate novel exploits faster than humans can triage findings. The product must answer: *what will attackers do next?* — not just *what's already wrong with your code?*

### 2.3 Fleet-Wide Detection Gains a New Urgency

Supply-chain backdoors, CDN hash consensus, ownership-transfer monitoring — these catch attacks in progress, not vulnerabilities waiting to be exploited. As TTE collapses, *in-progress detection* becomes more valuable than *pre-disclosure detection*.

### 2.4 Patch Velocity Measurement — The Missing Layer Between Detection and Simulation

Before predictive simulation becomes viable, the product needs a credibility signal that reactive detection still matters: **vendor responsiveness**. 

The Patch Velocity API (Phase 12) fills this gap by answering: *"How quickly does this vendor respond when a vulnerability is published?"* — turning raw CVE detection into actionable vendor-intelligence. See `docs/roadmap/12_patch_velocity_api.md`.

### 2.5 Updated Competitive Quadrant

```
                        Detect existing              Predict/Simulate
                        ──────────────────           ──────────────────

Reactive                Wordfence                      (nobody in WP space)
(waits for exploit)     Jetpack Protect
                        Sucuri

Proactive               This product (Layers 1-3)      THIS DOCUMENT ◄──
(finds vulns before     Patchstack                     "pre-crime" layer
 exploit exists)        WPScan                         (does not exist yet)
                        FireWP
```

**This is the next competitive frontier.** No WordPress security product today offers predictive simulation. The product that ships it first owns a new category.

### 2.5 Risk: The Collapse Threatens the Product Itself

If patch cycles become meaningless and TTE approaches zero, the market for vulnerability-scanning products contracts — because detection without prevention becomes a liability notification service. This is the existential risk the product must anticipate:

| Scenario | Likelihood | Implication |
|----------|-----------|-------------|
| TTE stays zero-day | Certain (current trajectory) | Reactive CVE scanning becomes a compliance checkbox, not a purchase driver |
| AI generates first exploits before human discovery | Probable (Google Big Sleep, Anthropic Claude 2026) | "Zero-day detection" claim becomes moot when AI already found and weaponised it |
| Patch deployment remains ~20 days | Certain (organisational inertia) | Detection window is negative — finding a vuln means you're already in the exploitation window |
| Regulatory liability shifts to vendors | Possible (Schneier's prediction, 20+ years late) | The buyer changes from site owner to plugin vendor/insurer |

The product must sell *prediction and prioritisation*, not *detection* — or it becomes a dashboard of bad news no one can act on.

---

## 3. The "Pre-Crime" Layer — Predictive Threat Simulation

The Minority Report analogy is precise: instead of waiting for a vulnerability to be discovered in the wild, we simulate *combinations of weaknesses* across a plugin's codebase and its dependencies, then model what an AI-driven attacker would find first.

### 3.1 Why This Is Now Feasible

Three converging trends make predictive simulation viable:

| Trend | What Changed | Why Now |
|-------|-------------|---------|
| **AST is the foundation** | We already parse plugin source into ASTs for taint analysis | The same AST can feed into graph-based vulnerability reachability analysis and generative simulation |
| **AI cost collapsed** | Exploit generation costs dropped from $10K+ to single-digit dollars (Kang 2024, Heelan 2026) | We can afford to *simulate the attacker's process* — not just find known patterns |
| **Graph models matured** | Knowledge graphs + LLMs can model dataflow, control flow, and dependency edges together | A holistic attack-surface model is buildable with off-the-shelf infra (AGE, Neo4j, or Postgres + pgvector) |

### 3.2 What It Would Surface

Instead of scanning for known sink-source patterns (the current AST approach), a simulation layer would answer these questions:

- **Cross-plugin attack chaining.** "If an attacker compromises plugin A's settings API, which sinks in plugin B become reachable that weren't reachable before?"
- **Low-severity-to-critical chains.** "Which combination of low-severity findings, when chained, forms a critical exploit path?" — the Swiss cheese model of vulnerability chains
- **AI red-team path ranking.** "What would an AI red-teamer find first if it had read access to this plugin's full source?"
- **Blast radius under hypothetical control.** "If this one function argument becomes attacker-controlled, what's the blast radius?" — a supply-chain impact question that current tools cannot answer until the exploit is live

### 3.3 How It Differs from Current AST

| | Current AST Taint Analysis | Predictive Simulation |
|---|---|---|
| **Input** | Source code | Source code + dependency graph + attacker model |
| **Query** | "Does untrusted input reach a dangerous sink?" | "What paths would an AI attacker exploit, in what order, with what combinations?" |
| **Output** | List of potential XSS/SQLi findings | Ranked attack chains with exploitability scores |
| **Time horizon** | Present — code as it is now | Future — what will be exploited next |
| **False positive handling** | Human triages findings | Simulation ranks by likelihood; human validates top N chains |
| **Competitive moat** | None (wp-taint-scan, FireWP can replicate) | Very high (requires AST graph + attacker model + simulation engine — no one in WP has this) |

### 3.4 Technical Sketch

A predictive simulation pipeline would compose:

1. **AST graph builder** (existing Phase 0b foundation) — maps every function, call site, variable assignment, and taint source/sink into a directed graph
2. **Dependency edge injection** — overlays cross-plugin call surfaces (WordPress hooks, REST endpoints, AJAX handlers, shortcodes, require/include chains)
3. **Attacker model** — a lightweight LLM or rule-based agent that walks the graph with an adversarial cost function: what can I reach with my current privileges? What's the cheapest next step?
4. **Chain ranker** — outputs prioritised exploit chains ranked by estimated exploit cost (cyclomatic complexity of path), estimated impact (privilege escalation potential, data exfiltration volume), and estimated detection likelihood (does the path touch observability hooks?)
5. **Simulation dashboard** — shows the top N attack chains on a per-plugin and per-site basis, with a "what changes when plugin X updates" delta view

### 3.5 Implementation Considerations

| Dimension | Lightweight (Phase X) | Full (Phase X+1) |
|-----------|----------------------|-------------------|
| **Attacker model** | Rule-based graph walker with heuristic cost function | Fine-tuned small LLM (e.g., Llama 3 8B) generating candidate paths, scored by a verifier |
| **Graph storage** | Postgres JSON + adjacency lists inside existing schema | Apache AGE or pgvector for graph traversal queries |
| **Cross-plugin awareness** | Static analysis of WordPress hooks/add_action registrations across installed plugins | Full call-graph linking across all plugins on the site |
| **Output** | Ranked list of single-step exploit paths | Multi-step attack chains with conditional probabilities |
| **Runtime** | Seconds for single plugin | Minutes for full site graph |
| **Cloud dependency** | None (all on-device) | Optional: cloud-backed LLM scoring for deeper analysis |

The lightweight path is deliverable as a Phase 0c extension of the existing AST pipeline — same binary, same on-device execution model, same WordPress plugin interface.

---

## 4. Marketing Positioning for the Pre-Crime Layer

### 4.1 Core Narrative

> "Other scanners tell you what's broken. We show you what will break next."

> "Your plugins have thousands of code paths. Attackers only need one. Predictive simulation shows you which one — before the AI finds it."

### 4.2 Messaging Pyramid

| Layer | Audience | Message |
|-------|----------|---------|
| **One-liner** | Everyone | "The first WordPress security plugin that predicts how attackers will exploit your plugins — before any exploit exists." |
| **Tagline** | Landing page | "Known CVEs. Zero-day code flaws. Predictive attack chains. One plugin." |
| **L1: Known CVEs** | Compliance buyers | "Match every plugin against WPScan, Patchstack, NVD — same as every other scanner." |
| **L2: AST zero-day** | Technical buyers | "Find code-level vulnerabilities no CVE database knows about — via source-code analysis." |
| **L3: Fleet ecosystem** | MSPs / agencies | "Catch supply-chain backdoors and CDN tampering across every site you manage." |
| **L4: Predictive chains** | Decision-makers (NEW) | "See the attack path before the attacker does. Prioritise fixes by what an AI red-team would actually exploit." |

### 4.3 Positioning Statements

**For technical buyers (devs, security engineers):**
> "Patchstack and Wordfence check a database. We read your plugin source code. Then we simulate what an attacker would do with what we found — and show you the exploit chain before it exists."

**For agencies / MSPs:**
> "You manage 50+ client sites. You cannot patch everything. Predictive simulation tells you which vulnerability on which site an AI attacker will hit first — so you can prioritise instead of guessing."

**For plugin vendors (upstream sell):**
> "AI found 500+ bugs in open-source software in 2026. Your plugin will be next. We simulate exploit paths against your code before your users become victims — and before the CVE is filed."

**One-liner for the homepage:**
> "Detects zero-days. Predicts attack chains. The only WordPress plugin that does both."

### 4.4 What to NOT Claim

| Don't Say | Why |
|-----------|-----|
| "We predict every attack" | Impossible. Simulation is probabilistic, not deterministic. |
| "AI-proof your site" | AI is the attacker in this model — claiming AI-proof is a contradiction. |
| "Pre-crime for WordPress" | Fun in internal docs; too gimmicky and legally loaded for customer-facing copy. Use "predictive simulation" or "attack path prediction." |
| "No false positives" | Simulation generates ranked probabilities, not binary findings. The top of the list will sometimes be wrong. |
| "Stop zero-days before they happen" | You can't stop what you haven't found. You can surface what *would* be a zero-day *if* exploited. |

---

## 5. Research Questions to Validate

Before committing engineering resources to a simulation layer, these questions need answers:

1. **How well does current AST taint analysis correlate with actual exploit chains?** — If we back-test against known CVEs that had working exploits, does the AST graph surface the same path? If not, the simulation layer will inherit false negatives from the AST layer.

2. **What is the false-positive rate for cross-plugin chaining?** — Two plugins on the same site do not necessarily interact. Static analysis will overestimate reachability. How do we prune false edges?

3. **Can a rule-based attacker model beat random path selection?** — The simplest simulation baseline is "enumerate all paths and rank by complexity." Does a heuristic (least sanitisation, highest privilege target, shortest path) outperform enumeration? If not, the LLM layer adds cost without value.

4. **What is the latency budget for a predictive scan?** — Current AST scans run in seconds. Adding graph traversal + LLM scoring could push this to minutes. Is the trade-off acceptable for on-device execution?

5. **Will agencies pay for prioritisation?** — The core value prop (which vuln to fix first) competes with "fix everything" approaches from Patchstack auto-patches and Wordfence block-everything WAF. Do agencies perceive prioritisation as a painkiller or a vitamin?

6. **Does the simulation need cloud infrastructure?** — On-device LLM inference for attacker modelling is feasible today (llama.cpp, Ollama, gemma.cpp) but constrained. Cloud-backed simulation would be more capable but add the API dependency the product currently avoids. Where is the right split?

---

## 6. Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| **Simulation is too slow for on-device use** | Medium | High — kills the core distribution advantage | Start with rule-based graph walker (seconds), graduate to LLM scoring as optional cloud layer |
| **Simulation has no detectable signal above random** | Medium | Critical — invalidates the entire concept | Validate against historical CVEs before building. If AUC < 0.7, do not ship. |
| **Collapse accelerates past prediction utility** | Low | Medium — if TTE = 0 and exploit = automatic, knowing the path doesn't help | Prediction must feed into automated blocking (WAF rule generation, config lockdown) — not just a report |
| **Regulatory change shifts liability to vendors** | Low-Medium | Positive opportunity — the market shifts from site-owner-pays to vendor-pays | Position the simulation layer as vendor-side QA tool, not site-side scanner |
| **Patchstack or Wordfence ships predictive simulation first** | Medium | High — loses category ownership | The AST + graph combination is a prerequisite they do not have. Build the AST layer as the moat; simulation is the second derivative. |

---

## 7. Recommendation

**Add predictive threat simulation as a research track (Phase 0c candidate) rather than a committed roadmap item.**

The rationale:
- The zero day collapse is real and accelerating. Our reactive detection layers will lose value over time unless we add a predictive component.
- The technical prerequisites (AST pipeline, graph modelling, AI cost collapse) are now in place for the first time.
- No WordPress security competitor has this capability. First-mover advantage in a new detection category is the most defensible position available.
- The lightweight path (rule-based graph walker, on-device, Postgres-backed) is low-risk to prototype; the full path (LLM attacker model, cloud scoring) can be phased.

Validation gate: back-test against known WP plugin CVEs with published exploits. If the simulation surfaces the same exploit path as the real-world attack in ≥ 60% of cases, proceed to Phase 0c. If not, revisit the attacker model before committing.

**Net positioning with predictive simulation:**

> Four detection layers. No competitor has more than two.
>
> 1. Known CVEs — database matching every other scanner does
> 2. Zero-day code flaws — AST taint analysis no other WP plugin does
> 3. Supply-chain backdoors — fleet-wide detection no competitor does
> 4. Predictive attack chains — simulated exploit paths no one else has even attempted
>
> "The Minority Report is fiction. The math behind it is not."
