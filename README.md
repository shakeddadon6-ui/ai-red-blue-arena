# AI Red vs Blue Arena

**An adaptive AI attacker fights an AI defender across the MITRE ATT&CK kill chain — live, scored, and replayable.**

Most SOC portfolio projects show a dashboard. This one shows a *fight*: Red picks a technique, Blue reads the telemetry, generates a Sigma rule, makes a containment call, and both sides score. When Red gets caught, it adapts and comes back stealthier. Same seed, same match — every result is reproducible and testable.

![Arena](docs/arena.svg)

## Live demo

https://ai-red-blue-arena.vercel.app — static, no keys, no login.

## What happens in a match

Five scenarios, eight rounds each, every round mapped to a real MITRE ATT&CK technique:

| Scenario | Story | Techniques |
|---|---|---|
| Ransomware Precursor | Phishing → LSASS → SMB → encryption attempt | T1566.001, T1059.001, T1547.001, T1003.001, T1021.002, T1497, T1486, T1567.002 |
| Cloud Identity Takeover | Password spray → mailbox rule → payment fraud | T1110.003, T1078.004, T1098.002, T1087.004, T1078.003, T1114.002, T1562.008, T1657 |
| Supply-Chain & DNS C2 | Trojanized update → DNS beacon → build poisoning | T1195.002, T1204.002, T1071.004, T1018, T1552.001, T1053.005, T1048.003, T1495 |

Each round shows:

- **Red move** — technique, tactic, stealth and impact ratings, and how Red adapts after detection
- **Telemetry** — the exact log shape a SOC analyst would see (Sysmon, Entra ID, DNS, Exchange audit)
- **Blue response** — detection confidence, verdict (CONTAINED / DETECTED / MISSED), and a concrete containment action
- **Generated Sigma rule** — copy-ready YAML with MITRE tags and false-positive guidance
- **Score + org risk** — both teams score every round; risk rises on misses, falls on containment
- **Incident report** — full timeline export as Markdown at match end

## Human Analyst Mode (v1.2) — why this is not the other projects

The companion projects detect and triage alerts (AI SOC Triage) and visualize
live telemetry (3D Cyber Radar). Arena does something different: **it puts the
human analyst in the defender seat.** Each round you choose a containment
decision, you are scored against the AI defender, a Purple Team coach debriefs
your decision quality, and a what-if branch shows the risk you would have
saved by containing earlier. Exports now include an ATT&CK Navigator layer.

## Measured balance (v1.1)

500 seeded matches per scenario (v3.1.0): Blue wins 64.4% (ransomware), 21.4%
(identity), 4.8% (supply-chain), 9.2% (phishing), 10.8% (agent hijack). Detection averages 69-79%; containment is
the honest gap. Full table: [docs/BENCHMARK.md](docs/BENCHMARK.md).
Exports: Sigma pack, STIX 2.1 bundle, Markdown incident report. Difficulty:
easy / standard / hard. MITRE coverage: 12 tactics, 24 techniques.

## Why it is built this way

- **Deterministic engine** (`src/engine.js`): seeded RNG with per-round attack variants and observables. Every new match gets a fresh random seed, so repeated runs differ; entering a seed replays that exact fight.
- **Adaptive adversary**: detection raises Red's stealth for later rounds; a miss makes Red push impact. That feedback loop is the difference between a simulation and a slideshow.
- **Detection engineering, not just detection**: every round emits a Sigma rule a detection engineer could actually tune and ship.
- **Honest scope**: simulation only. No real attacks, no credentials, no network calls. Indicators use RFC 5737 documentation ranges and reserved domains.

## Run it

```bash
npm test          # engine test suite (node:test, zero dependencies)
npm start         # static server on http://localhost:4173
```

Or open `index.html` through any static host. There is no build step and no API key.

## Architecture

```
index.html          Arena UI (scoreboard, attack surface, timeline, Sigma, report)
src/engine.js       Scenarios, adaptive match engine, Sigma generator, report builder
tests/              Determinism, scoring, adaptation, Sigma and safety tests
docs/               Design notes and threat model
```

## Safety

See [SECURITY.md](SECURITY.md). In short: nothing here attacks anything. It models attacker and defender decisions so analysts can learn the reasoning safely.

## Author

Shaked Dadon — Information Systems student, SOC & cybersecurity, AI automation.
Companion projects: [AI SOC Triage Agent](https://github.com/shakeddadon6-ui/ai-soc-triage-agent) · [3D Cyber Radar](https://github.com/shakeddadon6-ui/3d-cyber-radar)


## v3.0 — take it to the edge

- **Phishing → BEC** and **AI Agent Hijack** scenarios join ransomware, identity and supply-chain: 5 scenarios, 40 MITRE techniques.
- **Academy mode**: every round teaches why the technique matters, what to check next, the common mistake — plus a quiz.
- **Animated battle momentum**, attack-surface pulse, analyst voice narration (Web Speech).
- **Defense-budget campaign**: spend 100 credits on EDR / SIEM tuning / MFA / DLP / segmentation / AI guardrails and fight all five scenarios; grade from Resilient to Breached.
- **Daily challenge** (same scenario+seed for everyone that day), **local leaderboard**, analyst XP ranks, **recruiter report** export, shareable replay links. A replay loads a built-in scenario and seed with a fresh analyst score. Links do not carry custom scenario definitions or difficulty settings.
- **Wazuh bridge**: paste `alerts.json` lines with rule levels 0–16 and get arena verdicts. Invalid records are skipped. MITRE technique IDs may be a string or a list. You can export a Wazuh local rule XML for any round.
- **Two-player pass-and-play**: Red picks stealth/balanced/loud, Blue picks containment.
- **Community scenarios**: export/import scenario JSON with strict validation (8 rounds, MITRE ids, documentation IPs only).
- **Interactive MITRE grid**, **Tier-2 investigation** scoring, and a **detection tuning lab** measuring precision/recall/false-positives across thresholds.

Honest scope stays: deterministic simulation. The Wazuh bridge parses real alert shapes, but no live SIEM is connected from the browser; community scenarios are validated, not sandboxed code.
