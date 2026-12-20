# Benchmark — measured, not claimed

500 seeded matches per scenario, run locally with `benchmark(id, 500)` (v3.1.0, seeded variants):

| Scenario | Blue win rate | Avg detection | Avg containment | Avg final risk |
|---|---:|---:|---:|---:|
| Ransomware Precursor | 64.4% | 78.8% | 34.6% | 5.0 |
| Cloud Identity Takeover | 21.4% | 78.6% | 25.6% | 18.6 |
| Supply-Chain & DNS C2 | 4.8% | 72.9% | 17.7% | 32.7 |
| Phishing → BEC | 9.2% | 69.0% | 17.5% | 33.3 |
| AI Agent Hijack | 10.8% | 76.4% | 20.2% | 25.0 |

Reading: detection is strong everywhere; containment is the gap. That is the honest SOC lesson of the arena: seeing is not stopping. Each new match in the UI gets a fresh random seed with seeded attack variants and observables, so repeated runs differ; entering the same seed replays the identical match for reproducibility.
