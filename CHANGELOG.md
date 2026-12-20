# Changelog

## 3.1.1
- Fix Tier-2 spoiler: investigation questions/findings stay locked and hidden until the match is run to the last round; reset on new random match, scenario, seed and difficulty change (score button disabled while locked)
- Fix mobile hero: banner capped at 96px, smaller title, intro clamped to 3 lines on small screens so the game controls are visible without a long scroll
- Regression tests for the Tier-2 lock/reset wiring and the mobile hero cap

## 3.1.0
- Fix repeated identical matches: fresh random seed on load, scenario change, reset and every new run
- Seeded per-round attack variants, host/event/window/source observables, wider stealth/impact/confidence variation
- Regression tests: 50 seeds produce visibly distinct matches; same seed still replays identically

## 3.0.0
- Two new scenarios: Phishing → BEC and AI Agent Hijack (5 scenarios, 40 techniques)
- Academy mode: per-technique lessons + quiz; animated battle momentum bar
- Defense-budget campaign with tool selection across all scenarios
- Daily challenge, local leaderboard, analyst XP ranks, recruiter report
- Wazuh bridge: import alerts.json, export local rule XML
- Two-player pass-and-play, community scenario import/export with validation
- Interactive MITRE grid, Tier-2 investigation scoring, detection tuning lab
- Analyst voice narration (Web Speech), shareable replay links

## 1.2.0
- Human Analyst Mode: play Blue, scored decisions vs AI defender
- Purple Team coach debrief + what-if containment branching
- ATT&CK Navigator layer export
- 17 tests


## 1.0.0 — 2026-12-20
- Three 8-round scenarios (ransomware, cloud identity, supply-chain/DNS C2)
- Adaptive Red AI: stealth rises after detection, impact push after a miss
- Blue AI verdicts with confidence, containment actions and org-risk state
- Sigma rule generation per round with MITRE tags
- Replayable seeded matches, timeline scrubbing, incident report export
- Zero-dependency test suite covering determinism, scoring and safety

## 1.1.0
- Benchmark (500 seeds/scenario), difficulty levels, MITRE coverage matrix
- Sigma pack + STIX 2.1 export, measured balance tuning, case study
