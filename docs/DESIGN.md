# Design notes

## Problem
SOC portfolios usually prove tooling. Hiring managers also want judgment:
can the candidate reason like an attacker, read telemetry like an analyst,
and write a detection like an engineer — in one sitting?

## Answer
A scored, replayable match. Red and Blue are both modeled agents with
explicit state: stealth, impact, confidence, risk, score. The adaptation
rule is the core mechanic — detection makes Red stealthier, a miss makes
Red bolder — because real adversaries adapt and static demos do not.

## Determinism as a feature
Seeded RNG (mulberry32) makes every match an experiment with a known
outcome. Tests assert replay identity, score accumulation, adaptation,
Sigma shape, and absence of real indicators.

## Scoring model
- Blue confidence blends telemetry quality (inverse stealth), impact, and
  seeded jitter. >=62 contained, >=42 detected, otherwise missed.
- Red scores more on misses; Blue scores most on containment.
- Org risk is a separate state variable so a Blue win can still leave
  residual risk worth discussing in an interview.

## Roadmap
- Endpoint agent telemetry import (Wazuh alerts.json) as a fourth scenario
- Sigma rule validation against labeled benign/malicious fixtures
- Multiplayer analyst mode: human plays Blue against adaptive Red
