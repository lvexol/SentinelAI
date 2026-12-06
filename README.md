# SentinelAI

SentinelAI is an AI-assisted Security Information and Event Management (SIEM) dashboard that helps SOC analysts triage alerts, understand attacks, track threat intelligence and manage patching. It runs entirely in the browser: plain HTML, CSS and JavaScript, with no build step and no backend.

![SOC dashboard](docs/screenshots/02-dashboard.png)

> **Status: working prototype / learning project.** The detection "models" are deterministic rules and statistics over seeded demo data, not trained ML, and data lives in `localStorage`. See [Limitations](#limitations) and [docs/RESEARCH.md](docs/RESEARCH.md) before using any of it for real monitoring.

## Screenshots

| | |
|---|---|
| ![Login](docs/screenshots/01-login.png)<br>**Login** with demo roles | ![AI Copilot](docs/screenshots/03-copilot.png)<br>**AI Copilot** alert analysis and kill-chain stage |
| ![Threat intel](docs/screenshots/04-threat-intel.png)<br>**Threat Intelligence** IOC lookup | ![MITRE ATT&CK](docs/screenshots/05-mitre-attack.png)<br>**MITRE ATT&CK** matrix heat map |
| ![Patch dashboard](docs/screenshots/06-patch-dashboard.png)<br>**Patch Management** dashboard | ![Patch monitoring](docs/screenshots/07-patch-monitoring.png)<br>**Deployment monitoring** |

## By the numbers

| | |
|---|---|
| Application code | ~3,350 lines of JavaScript across 7 modules, plus CSS and one HTML shell |
| Dependencies | 0 (no framework, no build step, no `node_modules`) |
| ATT&CK coverage view | 13 tactics, 90 techniques |
| Demo dataset | 12 alerts, 10 patches, 7 assets, 10 deployments, 8 threat indicators, 5 response playbooks |
| Detection rules | 8 command patterns (each mapped to a MITRE technique) plus IOC IP, domain and hash lists |
| Ensemble on the demo alerts | 8 Critical, 3 High, 1 Medium; organisation risk score 53 (High) |
| Roles | 3 (admin, analyst, viewer), 11 permissions |
| Tests | 39 unit tests (~370 lines) in about 2 seconds, plus a headless-Chrome smoke test covering 9 views |
| Security issues fixed in v2.1 | 8 (see below) |

## Features

| Module | What it does |
|---|---|
| **SOC Dashboard** | Open/critical alert counts, org-wide and per-asset risk scores, live threat feed, response playbooks, ATT&CK coverage, patch summary. |
| **AI Copilot** | Per-alert analysis: ensemble score, kill-chain stage, plain-English attack narrative, signature hits, remediation steps and MITRE mitigations. Status updates, false-positive marking, playbook runs. |
| **Detection engine** (`ml.js`) | Three scorers (anomaly, signature, behavior) combined by weighted ensemble with false-positive damping. `mlEngine.detectLog(line)` scores a raw log line against an IOC database and command-pattern rules, mapped to MITRE techniques. |
| **Threat Intelligence** | IOC lookup (IP, domain, hash, URL) against a local IOC set, feed overview. |
| **MITRE ATT&CK** | Tactic/technique matrix with hit-count heat map. |
| **Patch Management** | Patch repository, assignment to assets (single and bulk), deployment monitoring, reports. |
| **Auth and RBAC** | Login with lockout after 5 failures, 30-minute session, `admin` / `analyst` / `viewer` permission matrix. |

## Quick start

```bash
git clone https://github.com/lvexol/SentinelAI.git
cd SentinelAI
npm start            # serves on http://localhost:8080  (or open index.html directly in Chrome)
```

Demo accounts (shown on the login screen):

| User | Password | Role |
|---|---|---|
| `admin` | `Admin@123` | Full access |
| `analyst` | `Analyst@123` | Assign, update status, run playbooks |
| `viewer` | `Viewer@123` | Read-only |

The login uses the Web Crypto API, which needs `https://`, `http://localhost` or a `file://` page.

## Project structure

```
index.html      App shell (sidebar + main area), script load order
style.css       Dark SOC theme
db.js           localStorage "database", seed data, risk scoring, playbook triggers, esc() HTML escaper
auth.js         PBKDF2 password hashing, HMAC-SHA256 JWT sessions, RBAC, login screen
ml.js           Anomaly / signature / behavior scorers, ensemble, detectLog()
copilot.js      Alert feed, AI analysis panel, playbook runner, alert simulator
threat.js       Threat-intel lookup and MITRE ATT&CK matrix
patch.js        Patch management (dashboard, repository, assignment, monitoring, reports)
app.js          Router, SOC dashboard, bootstrap
tests/          Node unit tests + headless-Chrome smoke test
docs/RESEARCH.md   Product research, design analysis and roadmap
```

## Testing

```bash
npm test         # 39 unit tests, Node >= 20, no dependencies
npm run smoke    # loads the real app in headless Chrome, logs in, renders every page, checks for XSS and console errors
```

The unit tests load the real source files into a sandbox with stubbed storage, so they cover the shipped code: auth (hashing, lockout, token tampering/expiry/forgery, RBAC), database logic (cascades, unique ids, risk scoring, corrupt storage), playbook triggers, HTML escaping and the detection engine.

## What changed in v2.1

- **Fixed a syntax error in `threat.js`** that stopped the whole file from loading, which also broke the dashboard's ATT&CK panel and the Threat Intel / MITRE pages.
- **Auth hardening:** salted PBKDF2-SHA256 password hashes (was plaintext), HMAC-SHA256 token signatures with a random per-session secret (was a 32-bit checksum with a secret hard-coded in source), constant-time comparisons. Removed the false "AES-256" claim from the login footer.
- **Stored XSS fixed:** patch names, vendors, descriptions, notes and IOC input are now HTML-escaped.
- **Playbooks actually evaluate their triggers** (`=`, `>`, `<`, AND across clauses). Before, they matched on substrings and ignored the confidence/age conditions. Enabled/disabled state now persists.
- **ID collisions fixed:** ids were derived from list length plus a millisecond timestamp, so add/delete/add could produce duplicates.
- New `detectLog()` log scoring, tests, `package.json`, this README and the research report.

## Limitations

- **Client-side only.** Anything in browser storage can be edited by the person at the keyboard, so RBAC and lockout are demonstrations of the logic, not security boundaries. A real deployment needs a server enforcing auth and permissions.
- **Demo credentials ship in the source** (`SEED_USERS` in `db.js`) because they are shown on the login screen.
- **The "ML" is not trained.** Anomaly, behavior and per-alert signature scores are derived from seeded values plus a hash-based pseudo-random component. The accuracy/precision/recall figures are illustrative constants. Only `detectLog()` and the trigger evaluator are genuinely rule-driven end to end.
- **No real log ingestion or threat-feed APIs.** Alerts are seeded or generated from templates; the lookup page uses a local IOC set and simulated reputation scores.

## Roadmap

1. Backend (Node or Flask) with a real database, server-side auth and audit log.
2. Log ingestion (syslog / Windows Event / Sigma rules) feeding `detectLog()`-style rules.
3. Real threat-feed integrations (AbuseIPDB, OTX, VirusTotal) with caching and rate limits.
4. Evaluate the detectors on labelled data (e.g. CIC-IDS2017, LANL) and report real precision/recall.
5. LLM investigation assistant and SOAR actions behind human approval.

## License

Mozilla Public License 2.0 — see [LICENSE](LICENSE).
