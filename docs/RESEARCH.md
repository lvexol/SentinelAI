# SentinelAI — Product Research & Analysis

*Scope: what SentinelAI is, how well it does it, where it sits among real SIEM/SOC tooling, and what to build next. Findings about the code were verified by reading it and by running the test suite and a headless-Chrome smoke test. Statements about the wider market are general background, not benchmarked claims.*

## 1. What the product is

A single-page, browser-only SOC console combining five workflows that are usually separate tools:

1. **Alert triage** — a feed of alerts with severity, MITRE technique/tactic and a confidence score.
2. **Explanation** — a copilot panel that turns an alert into a narrative, a kill-chain position and remediation steps.
3. **Threat intelligence** — IOC lookup and an ATT&CK coverage matrix.
4. **Exposure management** — patch repository, assignment to assets, deployment tracking.
5. **Risk scoring** — per-asset and organisation risk blending patch compliance (0–40) with open-alert severity (0–60).

The unusual (and good) idea is **joining patch state and alert state per asset** in one risk number, which many standalone SIEMs do not do natively.

## 2. Architecture

- 8 JS files, ~4k lines, global scope, load-order dependent (`db → auth → ml → copilot → threat → patch → app`).
- Rendering by building HTML strings and assigning `innerHTML`.
- Persistence in `localStorage` (patches/assets/assignments, users, threats, alerts, playbooks); session token in `sessionStorage`.
- No network calls apart from a Google Fonts stylesheet.

**Strengths:** zero setup, easy to demo, clear module boundaries, a good data model (assets ↔ assignments ↔ patches; alerts carry technique, tactic, asset).
**Weaknesses:** global namespace, string-concatenated HTML (the root cause of the XSS fixed in v2.1), no module system, no backend.

## 3. Findings from the audit

| # | Finding | Severity | Status |
|---|---|---|---|
| 1 | `threat.js` had a syntax error (`'\\''` inside a template). The file never loaded, so `ATTACK_MATRIX` and the threat/MITRE renderers were undefined and the dashboard's ATT&CK panel would throw. | High | Fixed |
| 2 | Passwords stored and compared in plaintext. | High | Fixed (salted PBKDF2-SHA256, 100k iterations) |
| 3 | JWT "signature" was a 32-bit non-cryptographic hash with the secret hard-coded in a public file — forgeable in seconds. | High | Fixed (HMAC-SHA256, random per-session secret, timing-safe compare) |
| 4 | Stored XSS: patch/assignment/alert text and IOC input were interpolated into `innerHTML` unescaped. | High | Fixed (`esc()`), verified by smoke test |
| 5 | Playbook triggers matched by substring and ignored `confidence`/`age` clauses; `technique=T1059` also fired for `T1059.001`. | Medium | Fixed (`evaluateTrigger`) |
| 6 | Entity ids built from `list.length + 1` + millisecond timestamp collide after delete-then-add. | Medium | Fixed (`uid()`) |
| 7 | Playbook enable/disable lived in a constant and was lost on reload. | Low | Fixed |
| 8 | Login footer claimed "AES-256 encryption" that does not exist. | Low | Fixed (text now states what is used) |
| 9 | All client-side checks (RBAC, lockout, expiry) can be bypassed by editing storage or calling functions from the console. | Inherent | Documented; needs a backend |
| 10 | Model scores are hash-seeded pseudo-random values; displayed accuracy/precision/recall are constants. | Honesty | Documented in README |

## 4. How the detection actually works (and what it is worth)

| Component | Real behaviour |
|---|---|
| Anomaly Detector | Uses the alert's `anomalyScore` if present, otherwise a hash of the alert id; adds fixed boosts for exfiltration/C2/impact/lateral tactics. The feature bars are the same hash value rescaled. Not an Isolation Forest. |
| Signature Matcher | Same pattern: seeded score + 10 for a short list of "known bad" techniques; rule hits come from technique equality with `IOC_DB.patterns`. |
| Behavior Analyzer | Seeded score + tactic→kill-chain-stage map (this map is real and useful). The "event sequence" list is static text. |
| Ensemble | Weighted sum (0.35 / 0.40 / 0.25) with a 0.65 penalty when fewer than two models exceed 45. The **false-positive damping idea is sound** and is the most "ML-like" logic present. |
| `detectLog()` (new) | Genuinely evaluates a raw line: command regexes, IOC IP/domain/hash lookup, MITRE mapping, corroboration bonus. Deterministic and tested. |

**Assessment:** as a UX and workflow prototype it is convincing; as a detector it is a scoring *simulator*. That is fine for a demo and a portfolio piece, but it should not be presented as trained ML. The honest path forward is to make the simulated pieces real one at a time (section 6).

## 5. Positioning against real tools

| Capability | SentinelAI today | Typical SIEM/SOAR (Splunk, Elastic Security, Wazuh, Sentinel…) |
|---|---|---|
| Log ingestion & normalisation | none | core feature |
| Detection content | ~8 regexes + small IOC set | thousands of rules (Sigma, vendor content) |
| Correlation | per-alert only | multi-event, time-windowed |
| ATT&CK mapping | per alert, static matrix | per rule, coverage reporting |
| Case management | status field + notes | full workflow, SLA, audit trail |
| Patch/exposure view in same UI | **yes** (differentiator) | usually a separate product |
| Explanation for juniors | **yes** (narrative + remediation) | limited; LLM assistants emerging |
| Multi-user, audit, HA | no | yes |

**Niche that fits:** a lightweight teaching/triage console for junior analysts and small teams — where "explain this alert and tell me what to do" plus "is this host also unpatched?" is the valuable combination. Competing on detection breadth is not realistic; integrating with existing detection (Wazuh/Elastic/Sigma) and being the *analyst-facing layer* is.

## 6. Recommended roadmap

**Near term (days)**
- Replace string-built HTML with a tiny `html` tagged template that escapes by default, so XSS cannot regress.
- Add input validation on forms (dates, severity enums, required fields) and a "reset demo data" button.
- Wire `detectLog()` into a "paste logs" panel on the Copilot page; every finding becomes a real alert with technique and score.

**Medium term (weeks)**
- Backend (Node/Express or Flask) owning users, alerts and audit log; JWTs issued server-side; RBAC enforced there.
- Ingest Sigma rules (YAML) and Wazuh/Elastic alerts; map rule tags to ATT&CK automatically.
- Real intel feeds (AbuseIPDB, OTX, VirusTotal) with caching and rate-limit handling.
- Time-windowed correlation: e.g. failed logins → success → new scheduled task on the same host within 30 min = one incident.

**Longer term**
- Train and *measure* an anomaly model on public labelled data (CIC-IDS2017 for network, LANL for auth); publish real precision/recall and replace the constants.
- LLM investigation assistant that summarises an incident from evidence, with citations to the log lines it used, and proposes (never auto-executes) response actions; human approval for any containment (isolate, block, disable account).
- Metrics a SOC cares about: MTTD, MTTR, alert-to-incident ratio, false-positive rate per rule.

## 7. Risks to manage

- **Over-claiming:** simulated scores presented as ML erode trust; label them or replace them.
- **Automation blast radius:** auto-isolate/block playbooks need approval gates, scoped targets and a kill switch.
- **LLM hallucination** in an investigation assistant: require grounding in retrieved evidence, show sources, never let free text drive actions.
- **Data sensitivity:** real logs contain credentials and PII; a browser-only design is unsuitable for them.

## 8. Test evidence (v2.1)

- `npm test` — 39 unit tests pass (auth, RBAC, token forgery/expiry, db, playbooks, escaping, detection, syntax of every file).
- `npm run smoke` — headless Chrome: login, all 6 pages and 3 patch sub-pages render, alert analysis renders, stored-XSS payload inert, 0 console errors.
- Not covered: visual/layout regression, cross-browser (only Chrome tested), accessibility, performance with large datasets.
