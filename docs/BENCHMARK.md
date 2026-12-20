# Benchmark — measured, not claimed

500 seeded matches per scenario, run locally with `benchmark(id, 500)`:

| Scenario | Blue win rate | Avg detection | Avg containment | Avg final risk |
|---|---:|---:|---:|---:|
| Ransomware Precursor | 80.2% | 80.7% | 33.7% | 1.0 |
| Cloud Identity Takeover | 30.2% | 87.2% | 20.0% | 6.6 |
| Supply-Chain & DNS C2 | 12.6% | 83.5% | 8.5% | 19.7 |

Reading: detection is strong everywhere; containment is the gap, especially
against a trusted supply-chain channel. That is the honest SOC lesson of the
arena: seeing is not stopping. Same seeds replay identically, so anyone can
reproduce these numbers with `npm test` and the benchmark export in the UI.
