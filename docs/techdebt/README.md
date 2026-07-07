# Technical Debt Register

This directory documents AI-era security findings identified during the automated scan. Each finding includes the category reference, risk rating, and recommended fix. Findings marked as ✅ Resolved have been remediated.

Priority order: High → Medium within each file.

## Quick Reference

| ID | Finding | Severity | Category | Chain | Status |
|----|---------|----------|----------|-------|--------|
| TD-01 | `.env` credentials baked at build time | 🟠 High | Cat 10 | `enables-next-step` | Pending |
| TD-02 | Placeholder API URLs in production code paths | 🟠 High | Cat 10 | `full-chain-enabler` | Pending |
| TD-03 | ZIP extraction without path traversal protection | 🟠 High | Cat 10 | `enables-next-step` | ✅ Resolved |
| TD-04 | No bot/AI crawler detection on public endpoints | 🟠 High | Cat 18 | `enables-next-step` | Pending |
| TD-05 | No rate limiting on any endpoint | 🟠 High | Cat 19/20 | `chain-amplifier` | Pending |
| TD-06 | No anomaly detection or alerting on patch failures | 🟡 Medium | Cat 21 | `chain-amplifier` | Pending |
| TD-07 | SHA-256 algorithm hardcoded with no abstraction | 🟡 Medium | Cat 16 | `standalone` | Pending |
| TD-08 | `ini_get` monkey-patching permitted via Patchwork | 🟡 Medium | Cat 12 | `enables-next-step` | Pending |
| TD-09 | No SAST or security review gates for AI-generated code | 🟡 Medium | Cat 15 | `chain-amplifier` | Pending |
| TD-10 | Identifiable User-Agent in health check traffic | 🟡 Medium | Cat 18 | `enables-next-step` | Pending |
| TD-11 | No CI/CD pipeline or automated release process | 🔴 Critical | Cat 9/15 | `chain-amplifier` | Pending |
| TD-12 | Codacy MCP instructions lack security guardrails | 🟠 High | Cat 17 | `full-chain-enabler` | Pending |
| TD-13 | No WordPress-specific CVE database integration | 🔴 Critical | Cat 8 | `full-chain-enabler` | Pending |
| TD-14 | Synchronous API calls block main request thread | 🟡 Medium | Cat 22 | `chain-amplifier` | Pending |
| TD-15 | No queue management for batch operations | 🟡 Medium | Cat 22 | `chain-amplifier` | Pending |
| TD-16 | N+1 HTTP requests in patch velocity / canary / soak checks | 🔴 Critical | Cat 22 | `chain-amplifier` | Pending |
| TD-17 | N+1 OSV detail requests | 🟠 High | Cat 22 | `chain-amplifier` | Pending |
| TD-18 | Triple directory walking | 🟠 High | Cat 22 | `standalone` | Pending |
| TD-19 | Unconditional loading of heavy scanner classes | 🟡 Medium | Cat 22 | `standalone` | Pending |
| TD-20 | O(n²) applied-patch membership check | 🟡 Medium | Cat 22 | `standalone` | Pending |
| TD-21 | Repeated `get_option()` calls for large datasets | 🟡 Medium | Cat 22 | `standalone` | Pending |
| TD-22 | Option thrashing in rollback store | 🟡 Medium | Cat 22 | `standalone` | Pending |
| TD-23 | Manifest re-reads per scan | 🟡 Medium | Cat 22 | `standalone` | Pending |
| TD-24 | Huge option payloads slow down all reads | 🟡 Medium | Cat 22 | `standalone` | Pending |
| TD-25 | AST scanner tokenization overhead | 🟡 Medium | Cat 22 | `standalone` | Pending |
| TD-26 | Concurrent scanner execution (source / AST / JS / OSV) | 🟠 High | Cat 22 | `chain-amplifier` | Pending |
| TD-27 | Background scan execution with non-blocking UI | 🟠 High | Cat 22 | `chain-amplifier` | Pending |
