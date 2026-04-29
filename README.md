# pf-consumer-readiness-checkpoint

Zero-dependency Consumer Readiness Checkpoint for the Post Fiat network.

Evaluates whether a prospective consumer's integration configuration is ready to consume signals from a target producer — **without requiring live connectivity**. Runs trust pre-checks, backtest viability, calibration adequacy, monitoring wiring, volume sufficiency, proof freshness, and configuration consistency checks against stored producer manifests.

## Quick Start

```bash
# One-command readiness check
python3 check_readiness.py \
  --config-dir consumer_fixtures/healthy_config/ \
  -o consumer_readiness_report.json --summary

# Verify the report
python3 verify_readiness.py consumer_readiness_report.json

# Run tests
python3 -m pytest tests/ -v
```

## What It Does

7 readiness checks evaluate consumer configuration against producer artifacts:

| Check | ID | Weight | Hard Gate | What It Validates |
|-------|----|--------|-----------|-------------------|
| Trust Pre-Check | C01 | 20% | Yes (AVOID) | Producer trust verdict, score thresholds, risk factors, dimension coverage |
| Backtest Viability | C02 | 15% | No | Accuracy, resolution rate, karma direction, days active, symbol coverage |
| Calibration Adequacy | C03 | 15% | No | ECE, Brier, reliability, populated bins, confidence quality |
| Monitoring Wiring | C04 | 15% | No | Alert channels, drift intervals, freshness, escalation policy |
| Configuration Consistency | C05 | 15% | No | Consumer ID, integration mode, risk tolerance, confidence bounds |
| Volume Sufficiency | C06 | 10% | No | Total/resolved signals, per-symbol counts, cadence |
| Proof Freshness | C07 | 10% | No | Days since last signal, drift status, metadata completeness |

### Verdicts

- **READY** (score >= 75%) — consumer can proceed with integration
- **READY_WITH_WARNINGS** (score 50-74%) — integration possible but issues should be addressed
- **NOT_READY** (score < 50% or hard gate triggered) — blockers must be resolved first

## Fixtures

3 deterministic fixture tiers demonstrate all verdict paths:

| Fixture | Verdict | Score | Grade | Description |
|---------|---------|-------|-------|-------------|
| `healthy_config/` | READY | 86% | A | Real sendoeth data, proper monitoring, full symbol coverage |
| `degraded_config/` | READY_WITH_WARNINGS | 70% | B | New producer, stale proof, missing routing, partial calibration |
| `broken_config/` | NOT_READY | 12% | F | AVOID trust verdict (hard gate), invalid config values |

## CLI Options

```bash
# Directory mode (auto-discovers consumer_config.json + producer_manifest.json)
python3 check_readiness.py --config-dir consumer_fixtures/healthy_config/ -o report.json

# Explicit paths mode
python3 check_readiness.py \
  --config consumer_fixtures/healthy_config/consumer_config.json \
  --producer consumer_fixtures/healthy_config/producer_manifest.json \
  -o report.json

# Hash chain linking to previous report
python3 check_readiness.py \
  --config-dir consumer_fixtures/healthy_config/ \
  --previous-report report.json \
  -o report_v2.json

# Print ASCII summary
python3 check_readiness.py --config-dir consumer_fixtures/healthy_config/ -o report.json --summary

# Print JSON to stdout
python3 check_readiness.py --config-dir consumer_fixtures/healthy_config/ -o report.json --json
```

Exit code 0 for READY/READY_WITH_WARNINGS, exit code 1 for NOT_READY.

## Verifier

Zero-trust verifier with 21 categories and 826 checks:

```bash
python3 verify_readiness.py examples/consumer_readiness_report.json
python3 verify_readiness.py examples/consumer_readiness_report.json --verbose  # show failures
```

## Report Structure

```
consumer_readiness_report.json
├── schema_version          "1.0.0"
├── meta                    report_id (CRC-*), timestamp, content_hash, consumer_id, offline_mode
├── source_artifacts[]      name, path, content_hash for each input file
├── consumer_config_summary echo of consumer config fields
├── checks[]                7 check results with PASS/WARN/FAIL, sub-checks, remediation
├── readiness_summary       overall verdict, score, grade, blockers, warnings
├── monitoring_thresholds   recommended vs configured values, gap analysis with severity
├── per_producer_summary[]  trust verdict, accuracy, caveats, integration safety per producer
├── hash_chain              SHA-256 content hash, report hash, artifact hashes, chain linking
└── limitations[]           8 items with bias direction and magnitude
```

## Dependencies

Python 3.8+ standard library only. No pip install required.

## Tests

265 tests across 24 test classes:

```bash
python3 -m pytest tests/ -v          # pytest
python3 -m unittest tests.test_readiness -v  # unittest
```
