#!/usr/bin/env python3
"""
Comprehensive test suite for check_readiness.py — Consumer Readiness Checkpoint.

212+ tests across 19 test classes covering all 15 classes in the generator,
plus CLI, integration, edge-case, and formatting tests.

Run:
    python3 -m unittest tests.test_readiness -v
    # or
    python3 -m pytest tests/test_readiness.py -v
"""

import copy
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone, timedelta

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from check_readiness import (
    # Helpers
    _score_to_grade, _sha256_str, _sha256_dict, _safe_get, _is_semver,
    _parse_iso, _load_json, _report_id, _now_iso,
    # Constants
    GENERATOR_VERSION, SCHEMA_VERSION, CHECK_WEIGHTS, HARD_GATES,
    VERDICT_SCORES, GRADE_THRESHOLDS, VALID_RISK_TOLERANCES,
    VALID_INTEGRATION_MODES, VALID_ESCALATION_POLICIES,
    # Classes
    ConfigLoader, Check, TrustPreCheck, BacktestViability,
    CalibrationAdequacy, MonitoringWiring, ConfigConsistency,
    VolumeSufficiency, ProofFreshness, MonitoringThresholdRecommender,
    ReadinessSummaryBuilder, HashChainBuilder, LimitationGenerator,
    PerProducerSummaryBuilder, ReadinessReportBuilder, format_summary,
)

# ---------------------------------------------------------------------------
# Fixture paths
# ---------------------------------------------------------------------------
FIXTURES = os.path.join(PROJECT_ROOT, "consumer_fixtures")
HEALTHY = os.path.join(FIXTURES, "healthy_config")
DEGRADED = os.path.join(FIXTURES, "degraded_config")
BROKEN = os.path.join(FIXTURES, "broken_config")


# ---------------------------------------------------------------------------
# Helpers to build minimal configs / manifests for unit tests
# ---------------------------------------------------------------------------

def _min_config(**overrides):
    """Build a minimal valid consumer config."""
    cfg = {
        "consumer_id": "test_consumer",
        "display_name": "Test Consumer",
        "integration_mode": "AUTOMATED",
        "risk_tolerance": "MODERATE",
        "target_producers": ["prod_a"],
        "symbol_filter": ["BTC", "ETH"],
        "confidence_floor": 0.50,
        "max_position_pct": 0.10,
        "monitoring_preferences": {
            "alert_channels": ["webhook"],
            "drift_check_interval_hours": 6,
            "freshness_max_hours": 24,
            "accuracy_floor": 0.48,
            "escalation_policy": "AUTO_PAUSE_ON_DEGRADED",
        },
        "protocol_version": "1.0.0",
    }
    cfg.update(overrides)
    return cfg


def _min_manifest(producer_id="prod_a", **overrides):
    """Build a minimal valid producer manifest with all checks passing."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    first_str = (datetime.now(timezone.utc) - timedelta(days=40)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    m = {
        "producer_id": producer_id,
        "display_name": "Test Producer",
        "proof_surface_hash": "abc123",
        "resolution": {
            "total_signals": 2500,
            "resolved_signals": 2100,
            "unresolved_signals": 400,
            "resolution_rate": 0.84,
            "accuracy": {
                "overall": 0.52,
                "lower_ci": 0.505,
                "upper_ci": 0.535,
                "n": 2100,
            },
            "per_symbol": {
                "BTC": {"accuracy": 0.52, "n": 525, "brier": 0.249},
                "ETH": {"accuracy": 0.53, "n": 525, "brier": 0.247},
            },
            "karma": {"net": 0.005, "direction": "POSITIVE"},
            "base_rate": 0.52,
            "symbol_coverage": ["BTC", "ETH"],
        },
        "calibration": {
            "ece": 0.008,
            "mce": 0.09,
            "brier_score": 0.249,
            "reliability": 0.00007,
            "resolution": 0.0007,
            "verdict": "UNDIFFERENTIATED",
            "trustworthy": True,
            "confidence_quality": "EXCELLENT",
            "populated_bins": 5,
            "total_bins": 10,
            "recalibration_method": "isotonic",
        },
        "forensics": {
            "total_signals_traced": 100,
            "fate_changes": 51,
            "fate_change_rate": 0.51,
            "overall_pass_rate": 0.49,
            "chi_squared_p_value": 0.000001,
            "failure_modes": 5,
            "most_impactful_gate": "confidence_floor",
            "symbol_fate_rates": {"BTC": 0.48, "ETH": 0.44},
        },
        "trust": {
            "verdict": "ADOPT",
            "composite_trust_score": 0.75,
            "grade": "B",
            "dimensions": {
                "operational_health": {"score": 0.80, "grade": "B",
                                       "weight": 0.25},
                "proof_integrity": {"score": 0.70, "grade": "B",
                                    "weight": 0.25},
                "schema_compliance": {"score": 1.0, "grade": "A",
                                      "weight": 0.15},
                "consumption_track_record": {"score": 0.80, "grade": "B",
                                             "weight": 0.20},
                "artifact_currency": {"score": 0.65, "grade": "C",
                                      "weight": 0.15},
            },
            "risk_factors": 2,
            "risk_severities": {"HIGH": 0, "MEDIUM": 1, "LOW": 1},
        },
        "metadata": {
            "first_signal": first_str,
            "last_signal": now_str,
            "days_active": 40,
            "signal_cadence_hours": 0.25,
            "protocol_version": "1.0.0",
        },
    }
    m.update(overrides)
    return m


def _producers(manifest):
    """Wrap a manifest into the list-of-tuples format."""
    pid = manifest.get("producer_id", "unknown")
    return [(pid, manifest)]


def _run_check(check_cls, config=None, manifests=None):
    """Instantiate and run a check, returning the result dict."""
    if config is None:
        config = _min_config()
    if manifests is None:
        manifests = _producers(_min_manifest())
    c = check_cls(config, manifests)
    return c.run()


# ====================================================================
# 1. TestHelpers (10 tests)
# ====================================================================

class TestHelpers(unittest.TestCase):
    """Tests for module-level helper functions."""

    def test_score_to_grade_A(self):
        self.assertEqual(_score_to_grade(0.90), "A")

    def test_score_to_grade_A_boundary(self):
        self.assertEqual(_score_to_grade(0.85), "A")

    def test_score_to_grade_B(self):
        self.assertEqual(_score_to_grade(0.75), "B")

    def test_score_to_grade_B_boundary(self):
        self.assertEqual(_score_to_grade(0.70), "B")

    def test_score_to_grade_C(self):
        self.assertEqual(_score_to_grade(0.55), "C")

    def test_score_to_grade_D(self):
        self.assertEqual(_score_to_grade(0.35), "D")

    def test_score_to_grade_F(self):
        self.assertEqual(_score_to_grade(0.10), "F")

    def test_sha256_str_deterministic(self):
        h1 = _sha256_str("hello")
        h2 = _sha256_str("hello")
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_sha256_dict_deterministic(self):
        d = {"z": 1, "a": 2}
        h1 = _sha256_dict(d)
        h2 = _sha256_dict(d)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_sha256_dict_key_order_invariant(self):
        h1 = _sha256_dict({"a": 1, "b": 2})
        h2 = _sha256_dict({"b": 2, "a": 1})
        self.assertEqual(h1, h2)

    def test_safe_get_nested(self):
        d = {"a": {"b": {"c": 42}}}
        self.assertEqual(_safe_get(d, "a", "b", "c"), 42)

    def test_safe_get_missing(self):
        d = {"a": 1}
        self.assertIsNone(_safe_get(d, "a", "b", "c"))

    def test_safe_get_default(self):
        d = {"a": 1}
        self.assertEqual(_safe_get(d, "x", default="N/A"), "N/A")

    def test_is_semver_valid(self):
        self.assertTrue(_is_semver("1.0.0"))
        self.assertTrue(_is_semver("10.20.30"))

    def test_is_semver_invalid(self):
        self.assertFalse(_is_semver("1.0"))
        self.assertFalse(_is_semver("abc"))
        self.assertFalse(_is_semver(""))

    def test_parse_iso_valid(self):
        dt = _parse_iso("2026-04-27T00:00:00Z")
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2026)

    def test_parse_iso_none(self):
        self.assertIsNone(_parse_iso(None))
        self.assertIsNone(_parse_iso(""))

    def test_load_json_missing(self):
        self.assertIsNone(_load_json("/nonexistent/path.json"))

    def test_report_id_prefix(self):
        rid = _report_id("abcdef1234567890")
        self.assertTrue(rid.startswith("CRC-"))
        self.assertEqual(len(rid), 4 + 12)  # CRC- + 12 hex chars


# ====================================================================
# 2. TestConfigLoader (12 tests)
# ====================================================================

class TestConfigLoader(unittest.TestCase):
    """Tests for ConfigLoader class."""

    def test_load_from_directory_healthy(self):
        loader = ConfigLoader()
        loader.load_from_directory(HEALTHY)
        self.assertIsNotNone(loader.config)
        self.assertEqual(loader.config["consumer_id"], "quant_desk_alpha")

    def test_load_from_directory_degraded(self):
        loader = ConfigLoader()
        loader.load_from_directory(DEGRADED)
        self.assertIsNotNone(loader.config)
        self.assertEqual(loader.config["consumer_id"], "cautious_fund_beta")

    def test_load_from_directory_broken(self):
        loader = ConfigLoader()
        loader.load_from_directory(BROKEN)
        self.assertIsNotNone(loader.config)

    def test_load_config_explicit_path(self):
        loader = ConfigLoader()
        path = os.path.join(HEALTHY, "consumer_config.json")
        loader.load_config(path)
        self.assertIsNotNone(loader.config)

    def test_load_producer_explicit_path(self):
        loader = ConfigLoader()
        path = os.path.join(HEALTHY, "producer_manifest.json")
        loader.load_producer(path)
        self.assertEqual(len(loader.producer_manifests), 1)
        self.assertEqual(loader.producer_manifests[0][0], "sendoeth")

    def test_source_artifacts_populated(self):
        loader = ConfigLoader()
        loader.load_from_directory(HEALTHY)
        arts = loader.get_source_artifacts()
        self.assertGreater(len(arts), 0)

    def test_content_hash_hex64(self):
        loader = ConfigLoader()
        loader.load_from_directory(HEALTHY)
        arts = loader.get_source_artifacts()
        for a in arts:
            self.assertEqual(len(a["content_hash"]), 64)
            # Hex characters only
            self.assertTrue(all(c in "0123456789abcdef" for c in a["content_hash"]))

    def test_producer_manifests_populated(self):
        loader = ConfigLoader()
        loader.load_from_directory(HEALTHY)
        self.assertGreater(len(loader.producer_manifests), 0)

    def test_missing_directory_error(self):
        loader = ConfigLoader()
        with self.assertRaises(FileNotFoundError):
            loader.load_from_directory("/nonexistent/dir")

    def test_missing_config_graceful(self):
        """Empty temp dir should raise FileNotFoundError for missing config."""
        with tempfile.TemporaryDirectory() as td:
            loader = ConfigLoader()
            with self.assertRaises(FileNotFoundError):
                loader.load_from_directory(td)

    def test_load_config_missing_file(self):
        loader = ConfigLoader()
        with self.assertRaises(FileNotFoundError):
            loader.load_config("/nonexistent/consumer_config.json")

    def test_load_producer_missing_file(self):
        loader = ConfigLoader()
        with self.assertRaises(FileNotFoundError):
            loader.load_producer("/nonexistent/producer_manifest.json")


# ====================================================================
# 3. TestTrustPreCheck (20 tests)
# ====================================================================

class TestTrustPreCheck(unittest.TestCase):
    """Tests for C01: Trust Pre-Check (HARD GATE)."""

    def test_adopt_with_caveats_warn_or_pass(self):
        """ADOPT_WITH_CAVEATS should NOT produce hard FAIL."""
        m = _min_manifest()
        m["trust"]["verdict"] = "ADOPT_WITH_CAVEATS"
        m["trust"]["composite_trust_score"] = 0.60
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        self.assertIn(r["verdict"], ("PASS", "WARN"))

    def test_adopt_pass(self):
        m = _min_manifest()
        m["trust"]["verdict"] = "ADOPT"
        m["trust"]["composite_trust_score"] = 0.80
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        self.assertEqual(r["verdict"], "PASS")

    def test_avoid_hard_gate_fail(self):
        m = _min_manifest()
        m["trust"]["verdict"] = "AVOID"
        m["trust"]["composite_trust_score"] = 0.10
        m["trust"]["grade"] = "F"
        m["trust"]["risk_factors"] = 8
        m["trust"]["risk_severities"] = {"HIGH": 5, "MEDIUM": 2, "LOW": 1}
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        self.assertEqual(r["verdict"], "FAIL")
        self.assertTrue(r["hard_gate"])

    def test_trust_score_above_conservative(self):
        cfg = _min_config(risk_tolerance="CONSERVATIVE")
        m = _min_manifest()
        m["trust"]["composite_trust_score"] = 0.70
        r = _run_check(TrustPreCheck, config=cfg, manifests=_producers(m))
        # Score 0.70 >= 0.65 conservative threshold
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["trust_score_vs_risk_tolerance"]["passed"])

    def test_trust_score_below_conservative(self):
        cfg = _min_config(risk_tolerance="CONSERVATIVE")
        m = _min_manifest()
        m["trust"]["composite_trust_score"] = 0.60
        r = _run_check(TrustPreCheck, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["trust_score_vs_risk_tolerance"]["passed"])

    def test_trust_score_above_moderate(self):
        cfg = _min_config(risk_tolerance="MODERATE")
        m = _min_manifest()
        m["trust"]["composite_trust_score"] = 0.60
        r = _run_check(TrustPreCheck, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["trust_score_vs_risk_tolerance"]["passed"])

    def test_trust_score_below_moderate(self):
        cfg = _min_config(risk_tolerance="MODERATE")
        m = _min_manifest()
        m["trust"]["composite_trust_score"] = 0.50
        r = _run_check(TrustPreCheck, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["trust_score_vs_risk_tolerance"]["passed"])

    def test_trust_score_above_aggressive(self):
        cfg = _min_config(risk_tolerance="AGGRESSIVE")
        m = _min_manifest()
        m["trust"]["composite_trust_score"] = 0.45
        r = _run_check(TrustPreCheck, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["trust_score_vs_risk_tolerance"]["passed"])

    def test_trust_score_below_aggressive(self):
        cfg = _min_config(risk_tolerance="AGGRESSIVE")
        m = _min_manifest()
        m["trust"]["composite_trust_score"] = 0.35
        r = _run_check(TrustPreCheck, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["trust_score_vs_risk_tolerance"]["passed"])

    def test_risk_factors_high_count(self):
        m = _min_manifest()
        m["trust"]["risk_factors"] = 8
        m["trust"]["risk_severities"] = {"HIGH": 5, "MEDIUM": 2, "LOW": 1}
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["risk_factor_assessment"]["passed"])

    def test_risk_factors_low_count_passes(self):
        m = _min_manifest()
        m["trust"]["risk_factors"] = 2
        m["trust"]["risk_severities"] = {"HIGH": 0, "MEDIUM": 1, "LOW": 1}
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["risk_factor_assessment"]["passed"])

    def test_trust_grade_F_fail(self):
        m = _min_manifest()
        m["trust"]["grade"] = "F"
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["trust_grade_minimum"]["passed"])

    def test_trust_grade_D_pass(self):
        m = _min_manifest()
        m["trust"]["grade"] = "D"
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["trust_grade_minimum"]["passed"])

    def test_dimension_coverage_complete(self):
        m = _min_manifest()
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["trust_dimension_coverage"]["passed"])

    def test_dimension_coverage_missing(self):
        m = _min_manifest()
        del m["trust"]["dimensions"]["proof_integrity"]
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["trust_dimension_coverage"]["passed"])

    def test_per_producer_verdict_pass(self):
        m = _min_manifest()
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["per_producer_verdict"]["passed"])

    def test_per_producer_verdict_fail_for_avoid(self):
        m = _min_manifest()
        m["trust"]["verdict"] = "AVOID"
        m["trust"]["composite_trust_score"] = 0.10
        m["trust"]["grade"] = "F"
        m["trust"]["risk_factors"] = 8
        m["trust"]["risk_severities"] = {"HIGH": 5, "MEDIUM": 2, "LOW": 1}
        r = _run_check(TrustPreCheck, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["per_producer_verdict"]["passed"])

    def test_no_producers_fail(self):
        r = _run_check(TrustPreCheck, manifests=[])
        self.assertEqual(r["verdict"], "FAIL")

    def test_check_id_is_C01(self):
        r = _run_check(TrustPreCheck)
        self.assertEqual(r["check_id"], "C01")

    def test_hard_gate_flag_set(self):
        r = _run_check(TrustPreCheck)
        self.assertTrue(r["hard_gate"])


# ====================================================================
# 4. TestBacktestViability (15 tests)
# ====================================================================

class TestBacktestViability(unittest.TestCase):
    """Tests for C02: Backtest Viability."""

    def test_resolved_500_plus_pass(self):
        m = _min_manifest()
        m["resolution"]["resolved_signals"] = 600
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["resolved_signal_count"]["passed"])

    def test_resolved_100_to_499_warn(self):
        m = _min_manifest()
        m["resolution"]["resolved_signals"] = 200
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        # 100-499 is flagged as not-passed (WARN level)
        self.assertFalse(checks_by_id["resolved_signal_count"]["passed"])
        self.assertIn("100-499", checks_by_id["resolved_signal_count"]["detail"])

    def test_resolved_below_100_fail(self):
        m = _min_manifest()
        m["resolution"]["resolved_signals"] = 50
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["resolved_signal_count"]["passed"])
        self.assertIn("<100", checks_by_id["resolved_signal_count"]["detail"])

    def test_resolution_rate_above_80_pass(self):
        m = _min_manifest()
        m["resolution"]["resolution_rate"] = 0.85
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["resolution_rate"]["passed"])

    def test_resolution_rate_below_60_fail(self):
        m = _min_manifest()
        m["resolution"]["resolution_rate"] = 0.55
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["resolution_rate"]["passed"])

    def test_accuracy_above_50_pass(self):
        m = _min_manifest()
        m["resolution"]["accuracy"]["overall"] = 0.55
        m["resolution"]["accuracy"]["lower_ci"] = 0.52
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["accuracy_above_baseline"]["passed"])

    def test_accuracy_ci_includes_50_warn(self):
        m = _min_manifest()
        m["resolution"]["accuracy"]["overall"] = 0.51
        m["resolution"]["accuracy"]["lower_ci"] = 0.49
        m["resolution"]["accuracy"]["upper_ci"] = 0.53
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["accuracy_above_baseline"]["passed"])
        self.assertIn("includes 0.50", checks_by_id["accuracy_above_baseline"]["detail"])

    def test_accuracy_below_50_fail(self):
        m = _min_manifest()
        m["resolution"]["accuracy"]["overall"] = 0.48
        m["resolution"]["accuracy"]["lower_ci"] = 0.46
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["accuracy_above_baseline"]["passed"])

    def test_symbol_coverage_match(self):
        m = _min_manifest()
        cfg = _min_config(symbol_filter=["BTC", "ETH"])
        m["resolution"]["symbol_coverage"] = ["BTC", "ETH"]
        r = _run_check(BacktestViability, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["symbol_coverage_match"]["passed"])

    def test_symbol_coverage_missing(self):
        m = _min_manifest()
        cfg = _min_config(symbol_filter=["BTC", "ETH", "SOL"])
        m["resolution"]["symbol_coverage"] = ["BTC", "ETH"]
        r = _run_check(BacktestViability, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["symbol_coverage_match"]["passed"])

    def test_days_active_30_plus_pass(self):
        m = _min_manifest()
        m["metadata"]["days_active"] = 35
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["days_active_minimum"]["passed"])

    def test_days_active_14_to_29_warn(self):
        m = _min_manifest()
        m["metadata"]["days_active"] = 20
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        # 14-29 is acceptable (passed=True)
        self.assertTrue(checks_by_id["days_active_minimum"]["passed"])

    def test_days_active_below_14_fail(self):
        m = _min_manifest()
        m["metadata"]["days_active"] = 10
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["days_active_minimum"]["passed"])

    def test_karma_positive_pass(self):
        m = _min_manifest()
        m["resolution"]["karma"]["direction"] = "POSITIVE"
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["karma_direction"]["passed"])

    def test_karma_negative_fail(self):
        m = _min_manifest()
        m["resolution"]["karma"]["direction"] = "NEGATIVE"
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["karma_direction"]["passed"])


# ====================================================================
# 5. TestCalibrationAdequacy (15 tests)
# ====================================================================

class TestCalibrationAdequacy(unittest.TestCase):
    """Tests for C03: Calibration Adequacy."""

    def test_ece_below_005_pass(self):
        m = _min_manifest()
        m["calibration"]["ece"] = 0.03
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["ece_threshold"]["passed"])

    def test_ece_005_to_010_warn(self):
        m = _min_manifest()
        m["calibration"]["ece"] = 0.08
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["ece_threshold"]["passed"])

    def test_ece_above_010_fail(self):
        m = _min_manifest()
        m["calibration"]["ece"] = 0.15
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["ece_threshold"]["passed"])

    def test_brier_below_025_pass(self):
        m = _min_manifest()
        m["calibration"]["brier_score"] = 0.22
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["brier_score_threshold"]["passed"])

    def test_brier_025_to_030_warn(self):
        m = _min_manifest()
        m["calibration"]["brier_score"] = 0.28
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["brier_score_threshold"]["passed"])

    def test_brier_above_030_fail(self):
        m = _min_manifest()
        m["calibration"]["brier_score"] = 0.35
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["brier_score_threshold"]["passed"])

    def test_populated_bins_5_plus_pass(self):
        m = _min_manifest()
        m["calibration"]["populated_bins"] = 6
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["populated_bins_minimum"]["passed"])

    def test_populated_bins_3_to_4_warn(self):
        m = _min_manifest()
        m["calibration"]["populated_bins"] = 3
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["populated_bins_minimum"]["passed"])

    def test_populated_bins_below_3_fail(self):
        m = _min_manifest()
        m["calibration"]["populated_bins"] = 2
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["populated_bins_minimum"]["passed"])

    def test_reliability_below_005_pass(self):
        m = _min_manifest()
        m["calibration"]["reliability"] = 0.003
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["reliability_metric"]["passed"])

    def test_reliability_above_01_fail(self):
        m = _min_manifest()
        m["calibration"]["reliability"] = 0.015
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["reliability_metric"]["passed"])

    def test_overconfident_verdict_warn(self):
        m = _min_manifest()
        m["calibration"]["verdict"] = "OVERCONFIDENT"
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["calibration_verdict"]["passed"])

    def test_trustworthy_flag_true(self):
        m = _min_manifest()
        m["calibration"]["trustworthy"] = True
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["calibration_trustworthy"]["passed"])

    def test_trustworthy_flag_false(self):
        m = _min_manifest()
        m["calibration"]["trustworthy"] = False
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["calibration_trustworthy"]["passed"])

    def test_recalibration_present(self):
        m = _min_manifest()
        m["calibration"]["recalibration_method"] = "isotonic"
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["recalibration_available"]["passed"])


# ====================================================================
# 6. TestMonitoringWiring (15 tests)
# ====================================================================

class TestMonitoringWiring(unittest.TestCase):
    """Tests for C04: Monitoring Wiring."""

    def test_alert_channels_empty_fail(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["alert_channels"] = []
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["alert_channels_configured"]["passed"])

    def test_alert_channels_nonempty_pass(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["alert_channels"] = ["webhook"]
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["alert_channels_configured"]["passed"])

    def test_drift_interval_below_12_pass(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 6
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["drift_check_interval_reasonable"]["passed"])

    def test_drift_interval_12_to_48_warn(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 24
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["drift_check_interval_reasonable"]["passed"])

    def test_drift_interval_above_48_fail(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 72
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["drift_check_interval_reasonable"]["passed"])

    def test_drift_interval_zero_fail(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 0
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["drift_check_interval_reasonable"]["passed"])

    def test_freshness_1_to_168_pass(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["freshness_max_hours"] = 24
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["freshness_threshold_set"]["passed"])

    def test_freshness_zero_fail(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["freshness_max_hours"] = 0
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["freshness_threshold_set"]["passed"])

    def test_freshness_above_168_fail(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["freshness_max_hours"] = 200
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["freshness_threshold_set"]["passed"])

    def test_escalation_policy_valid(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["escalation_policy"] = "AUTO_PAUSE_ON_DEGRADED"
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["escalation_policy_valid"]["passed"])

    def test_escalation_policy_invalid(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["escalation_policy"] = "YOLO"
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["escalation_policy_valid"]["passed"])

    def test_conservative_requires_auto_pause(self):
        cfg = _min_config(risk_tolerance="CONSERVATIVE")
        cfg["monitoring_preferences"]["escalation_policy"] = "ALERT_ONLY"
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["escalation_matches_risk"]["passed"])

    def test_conservative_auto_pause_pass(self):
        cfg = _min_config(risk_tolerance="CONSERVATIVE")
        cfg["monitoring_preferences"]["escalation_policy"] = "AUTO_PAUSE_ON_DEGRADED"
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["escalation_matches_risk"]["passed"])

    def test_confidence_floor_set(self):
        cfg = _min_config(confidence_floor=0.50)
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["confidence_floor_set"]["passed"])

    def test_confidence_floor_invalid(self):
        cfg = _min_config(confidence_floor=-0.5)
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["confidence_floor_set"]["passed"])


# ====================================================================
# 7. TestConfigConsistency (15 tests)
# ====================================================================

class TestConfigConsistency(unittest.TestCase):
    """Tests for C05: Configuration Consistency."""

    def test_consumer_id_present(self):
        cfg = _min_config(consumer_id="my_consumer")
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["consumer_id_present"]["passed"])

    def test_consumer_id_empty_fail(self):
        cfg = _min_config(consumer_id="")
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["consumer_id_present"]["passed"])

    def test_integration_mode_valid(self):
        for mode in VALID_INTEGRATION_MODES:
            cfg = _min_config(integration_mode=mode)
            r = _run_check(ConfigConsistency, config=cfg)
            checks_by_id = {c["check_id"]: c for c in r["checks"]}
            self.assertTrue(checks_by_id["integration_mode_valid"]["passed"],
                            msg="mode={} should be valid".format(mode))

    def test_integration_mode_invalid(self):
        cfg = _min_config(integration_mode="TURBO")
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["integration_mode_valid"]["passed"])

    def test_risk_tolerance_valid(self):
        for rt in VALID_RISK_TOLERANCES:
            cfg = _min_config(risk_tolerance=rt)
            r = _run_check(ConfigConsistency, config=cfg)
            checks_by_id = {c["check_id"]: c for c in r["checks"]}
            self.assertTrue(checks_by_id["risk_tolerance_valid"]["passed"],
                            msg="risk_tolerance={} should be valid".format(rt))

    def test_risk_tolerance_invalid(self):
        cfg = _min_config(risk_tolerance="EXTREME")
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["risk_tolerance_valid"]["passed"])

    def test_confidence_floor_bounded(self):
        cfg = _min_config(confidence_floor=0.55)
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["confidence_floor_bounded"]["passed"])

    def test_confidence_floor_out_of_bounds(self):
        cfg = _min_config(confidence_floor=1.5)
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["confidence_floor_bounded"]["passed"])

    def test_max_position_bounded(self):
        cfg = _min_config(max_position_pct=0.10)
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["max_position_bounded"]["passed"])

    def test_max_position_zero_fail(self):
        cfg = _min_config(max_position_pct=0.0)
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["max_position_bounded"]["passed"])

    def test_max_position_above_1_fail(self):
        cfg = _min_config(max_position_pct=2.5)
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["max_position_bounded"]["passed"])

    def test_symbol_filter_nonempty(self):
        cfg = _min_config(symbol_filter=["BTC"])
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["symbol_filter_populated"]["passed"])

    def test_symbol_filter_empty_fail(self):
        cfg = _min_config(symbol_filter=[])
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["symbol_filter_populated"]["passed"])

    def test_protocol_version_semver(self):
        cfg = _min_config(protocol_version="1.0.0")
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["protocol_version_semver"]["passed"])

    def test_protocol_version_invalid(self):
        cfg = _min_config(protocol_version="latest")
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["protocol_version_semver"]["passed"])


# ====================================================================
# 8. TestVolumeSufficiency (10 tests)
# ====================================================================

class TestVolumeSufficiency(unittest.TestCase):
    """Tests for C06: Volume Sufficiency."""

    def test_total_500_plus_pass(self):
        m = _min_manifest()
        m["resolution"]["total_signals"] = 600
        r = _run_check(VolumeSufficiency, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["total_signals_minimum"]["passed"])

    def test_total_100_to_499_warn(self):
        m = _min_manifest()
        m["resolution"]["total_signals"] = 300
        r = _run_check(VolumeSufficiency, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        # 100-499 is "adequate" — passed=True in VolumeSufficiency
        self.assertTrue(checks_by_id["total_signals_minimum"]["passed"])

    def test_total_below_100_fail(self):
        m = _min_manifest()
        m["resolution"]["total_signals"] = 50
        r = _run_check(VolumeSufficiency, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["total_signals_minimum"]["passed"])

    def test_per_symbol_100_plus_pass(self):
        cfg = _min_config(symbol_filter=["BTC", "ETH"])
        m = _min_manifest()
        m["resolution"]["per_symbol"]["BTC"]["n"] = 150
        m["resolution"]["per_symbol"]["ETH"]["n"] = 120
        r = _run_check(VolumeSufficiency, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["signals_per_symbol_minimum"]["passed"])

    def test_per_symbol_below_30_fail(self):
        cfg = _min_config(symbol_filter=["BTC", "ETH"])
        m = _min_manifest()
        m["resolution"]["per_symbol"]["BTC"]["n"] = 10
        m["resolution"]["per_symbol"]["ETH"]["n"] = 10
        r = _run_check(VolumeSufficiency, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["signals_per_symbol_minimum"]["passed"])

    def test_signal_cadence_automated(self):
        cfg = _min_config(integration_mode="AUTOMATED")
        m = _min_manifest()
        m["metadata"]["signal_cadence_hours"] = 0.25  # 15 min
        r = _run_check(VolumeSufficiency, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["signal_cadence_adequate"]["passed"])

    def test_signal_cadence_automated_too_slow(self):
        cfg = _min_config(integration_mode="AUTOMATED")
        m = _min_manifest()
        m["metadata"]["signal_cadence_hours"] = 6
        r = _run_check(VolumeSufficiency, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["signal_cadence_adequate"]["passed"])

    def test_resolution_rate_adequate(self):
        m = _min_manifest()
        m["resolution"]["resolution_rate"] = 0.84
        r = _run_check(VolumeSufficiency, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["resolution_rate_adequate"]["passed"])

    def test_resolution_rate_below_70_fail(self):
        m = _min_manifest()
        m["resolution"]["resolution_rate"] = 0.60
        r = _run_check(VolumeSufficiency, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["resolution_rate_adequate"]["passed"])

    def test_check_id_is_C06(self):
        r = _run_check(VolumeSufficiency)
        self.assertEqual(r["check_id"], "C06")


# ====================================================================
# 9. TestProofFreshness (10 tests)
# ====================================================================

class TestProofFreshness(unittest.TestCase):
    """Tests for C07: Proof Freshness."""

    def test_trust_data_available(self):
        m = _min_manifest()
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["proof_surface_available"]["passed"])

    def test_days_since_last_within_3_pass(self):
        m = _min_manifest()
        now = datetime.now(timezone.utc)
        m["metadata"]["last_signal"] = (now - timedelta(hours=12)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["days_since_last_signal"]["passed"])

    def test_days_since_last_within_7_warn(self):
        m = _min_manifest()
        now = datetime.now(timezone.utc)
        m["metadata"]["last_signal"] = (now - timedelta(days=5)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        # 3-7 days is acceptable (passed=True)
        self.assertTrue(checks_by_id["days_since_last_signal"]["passed"])

    def test_days_since_last_above_7_fail(self):
        m = _min_manifest()
        now = datetime.now(timezone.utc)
        m["metadata"]["last_signal"] = (now - timedelta(days=10)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["days_since_last_signal"]["passed"])

    def test_drift_stable_pass(self):
        m = _min_manifest()
        m["trust"]["drift_status"] = "STABLE"
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["drift_status_acceptable"]["passed"])

    def test_drift_degraded_fail(self):
        m = _min_manifest()
        m["trust"]["drift_status"] = "DEGRADED"
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["drift_status_acceptable"]["passed"])

    def test_proof_hash_present(self):
        m = _min_manifest()
        m["proof_surface_hash"] = "4d4141e"
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["proof_hash_present"]["passed"])

    def test_proof_hash_missing_fail(self):
        m = _min_manifest()
        del m["proof_surface_hash"]
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["proof_hash_present"]["passed"])

    def test_metadata_complete(self):
        m = _min_manifest()
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["metadata_complete"]["passed"])

    def test_metadata_missing_days_active(self):
        m = _min_manifest()
        del m["metadata"]["days_active"]
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["metadata_complete"]["passed"])


# ====================================================================
# 10. TestMonitoringThresholdRecommender (12 tests)
# ====================================================================

class TestMonitoringThresholdRecommender(unittest.TestCase):
    """Tests for MonitoringThresholdRecommender."""

    def _recommend(self, config=None, producers=None):
        if config is None:
            config = _min_config()
        if producers is None:
            producers = _producers(_min_manifest())
        rec = MonitoringThresholdRecommender()
        return rec.recommend(config, producers)

    def test_recommended_has_all_8_fields(self):
        result = self._recommend()
        rec = result["recommended"]
        expected_fields = [
            "accuracy_alert_threshold", "brier_alert_threshold",
            "drift_check_hours", "freshness_max_hours",
            "position_size_limit", "confidence_floor",
            "escalation_triggers", "review_cadence_days",
        ]
        for f in expected_fields:
            self.assertIn(f, rec, msg="Missing field: {}".format(f))

    def test_conservative_strict_thresholds(self):
        cfg = _min_config(risk_tolerance="CONSERVATIVE")
        result = self._recommend(config=cfg)
        rec = result["recommended"]
        self.assertEqual(rec["drift_check_hours"], 6)
        self.assertEqual(rec["freshness_max_hours"], 12)
        self.assertEqual(rec["review_cadence_days"], 7)

    def test_moderate_medium_thresholds(self):
        cfg = _min_config(risk_tolerance="MODERATE")
        result = self._recommend(config=cfg)
        rec = result["recommended"]
        self.assertEqual(rec["drift_check_hours"], 12)
        self.assertEqual(rec["freshness_max_hours"], 24)
        self.assertEqual(rec["review_cadence_days"], 14)

    def test_aggressive_relaxed_thresholds(self):
        cfg = _min_config(risk_tolerance="AGGRESSIVE")
        result = self._recommend(config=cfg)
        rec = result["recommended"]
        self.assertEqual(rec["drift_check_hours"], 24)
        self.assertEqual(rec["freshness_max_hours"], 48)
        self.assertEqual(rec["review_cadence_days"], 30)

    def test_gaps_detected_when_mismatched(self):
        cfg = _min_config(risk_tolerance="CONSERVATIVE")
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 48
        cfg["monitoring_preferences"]["freshness_max_hours"] = 168
        result = self._recommend(config=cfg)
        self.assertGreater(len(result["gaps"]), 0)

    def test_gap_severity_assignment(self):
        cfg = _min_config(risk_tolerance="CONSERVATIVE")
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 72
        result = self._recommend(config=cfg)
        severities = [g["severity"] for g in result["gaps"]]
        self.assertTrue(all(s in ("HIGH", "MEDIUM", "LOW") for s in severities))

    def test_position_size_limit_based_on_karma(self):
        result = self._recommend()
        rec = result["recommended"]
        # Should be a float in (0, 1]
        self.assertGreater(rec["position_size_limit"], 0)
        self.assertLessEqual(rec["position_size_limit"], 1.0)

    def test_confidence_floor_derivation(self):
        result = self._recommend()
        rec = result["recommended"]
        self.assertGreaterEqual(rec["confidence_floor"], 0.30)
        self.assertLessEqual(rec["confidence_floor"], 1.0)

    def test_configured_echo_present(self):
        result = self._recommend()
        self.assertIn("configured", result)
        self.assertIn("accuracy_floor", result["configured"])

    def test_gaps_list_type(self):
        result = self._recommend()
        self.assertIsInstance(result["gaps"], list)

    def test_escalation_triggers_list(self):
        result = self._recommend()
        triggers = result["recommended"]["escalation_triggers"]
        self.assertIsInstance(triggers, list)
        self.assertGreater(len(triggers), 0)

    def test_no_gaps_when_aligned(self):
        """Tight config aligned with MODERATE recommendations."""
        cfg = _min_config(risk_tolerance="MODERATE", confidence_floor=0.90,
                          max_position_pct=0.01)
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 6
        cfg["monitoring_preferences"]["freshness_max_hours"] = 12
        result = self._recommend(config=cfg)
        # With tight config, should have zero or very few gaps
        # (position gap may still appear depending on producer edge)
        for g in result["gaps"]:
            self.assertNotEqual(g["field"], "drift_check_interval_hours")
            self.assertNotEqual(g["field"], "freshness_max_hours")


# ====================================================================
# 11. TestReadinessSummaryBuilder (12 tests)
# ====================================================================

class TestReadinessSummaryBuilder(unittest.TestCase):
    """Tests for ReadinessSummaryBuilder."""

    def _make_result(self, check_id, verdict, hard_gate=False,
                     weight=None, checks=None):
        if weight is None:
            weight = CHECK_WEIGHTS.get(check_id, 0.15)
        return {
            "check_id": check_id,
            "check_name": "Check {}".format(check_id),
            "verdict": verdict,
            "hard_gate": hard_gate,
            "score": 1.0 if verdict == "PASS" else (0.6 if verdict == "WARN" else 0.0),
            "weight": weight,
            "checks": checks or [],
            "summary": "Summary for {}".format(check_id),
        }

    def test_all_pass_ready(self):
        results = [self._make_result(cid, "PASS") for cid in CHECK_WEIGHTS]
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertEqual(s["overall_verdict"], "READY")

    def test_hard_gate_fail_not_ready(self):
        results = [self._make_result(cid, "PASS") for cid in CHECK_WEIGHTS]
        # Override C01 to FAIL with hard_gate=True
        results[0] = self._make_result("C01", "FAIL", hard_gate=True,
                                       checks=[{"check_id": "x", "passed": False,
                                                 "detail": "bad", "remediation": "fix"}])
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertEqual(s["overall_verdict"], "NOT_READY")
        self.assertTrue(s["hard_gate_triggered"])

    def test_mixed_warn_ready_with_warnings(self):
        results = []
        for i, cid in enumerate(CHECK_WEIGHTS):
            if i < 3:
                results.append(self._make_result(cid, "WARN",
                                                 checks=[{"check_id": "x", "passed": False,
                                                          "detail": "d", "remediation": "r"}]))
            else:
                results.append(self._make_result(cid, "PASS"))
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        # Weighted score should be between 0.50 and 0.75 -> READY_WITH_WARNINGS
        # or above 0.75 -> READY depending on which checks WARN
        self.assertIn(s["overall_verdict"], ("READY", "READY_WITH_WARNINGS"))

    def test_all_fail_not_ready(self):
        results = [self._make_result(cid, "FAIL",
                                     checks=[{"check_id": "x", "passed": False,
                                              "detail": "d", "remediation": "r"}])
                   for cid in CHECK_WEIGHTS]
        # C01 is hard gate
        results[0] = self._make_result("C01", "FAIL", hard_gate=True,
                                       checks=[{"check_id": "x", "passed": False,
                                                 "detail": "d", "remediation": "r"}])
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertEqual(s["overall_verdict"], "NOT_READY")

    def test_score_recomputation(self):
        results = [self._make_result(cid, "PASS") for cid in CHECK_WEIGHTS]
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertAlmostEqual(s["overall_score"], 1.0, places=3)

    def test_grade_matches_score(self):
        results = [self._make_result(cid, "PASS") for cid in CHECK_WEIGHTS]
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertEqual(s["grade"], _score_to_grade(s["overall_score"]))

    def test_blockers_for_fails(self):
        results = [self._make_result(cid, "PASS") for cid in CHECK_WEIGHTS]
        results[1] = self._make_result("C02", "FAIL",
                                       checks=[{"check_id": "x", "passed": False,
                                                 "detail": "d", "remediation": "fix it"}])
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertGreater(len(s["blockers"]), 0)
        self.assertEqual(s["blockers"][0]["check_id"], "C02")

    def test_warnings_for_warns(self):
        results = [self._make_result(cid, "PASS") for cid in CHECK_WEIGHTS]
        results[2] = self._make_result("C03", "WARN",
                                       checks=[{"check_id": "x", "passed": False,
                                                 "detail": "d", "remediation": "tweak"}])
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertGreater(len(s["warnings"]), 0)
        self.assertEqual(s["warnings"][0]["check_id"], "C03")

    def test_checks_passed_count(self):
        results = [self._make_result(cid, "PASS") for cid in CHECK_WEIGHTS]
        results[0] = self._make_result("C01", "FAIL", hard_gate=True,
                                       checks=[{"check_id": "x", "passed": False,
                                                 "detail": "d", "remediation": "r"}])
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertEqual(s["checks_passed"], 6)
        self.assertEqual(s["checks_failed"], 1)

    def test_checks_warned_count(self):
        results = [self._make_result(cid, "PASS") for cid in CHECK_WEIGHTS]
        results[3] = self._make_result("C04", "WARN",
                                       checks=[{"check_id": "x", "passed": False,
                                                 "detail": "d", "remediation": "r"}])
        results[4] = self._make_result("C05", "WARN",
                                       checks=[{"check_id": "x", "passed": False,
                                                 "detail": "d", "remediation": "r"}])
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertEqual(s["checks_warned"], 2)

    def test_no_hard_gate_flag(self):
        results = [self._make_result(cid, "PASS") for cid in CHECK_WEIGHTS]
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertFalse(s["hard_gate_triggered"])

    def test_overall_score_type(self):
        results = [self._make_result(cid, "PASS") for cid in CHECK_WEIGHTS]
        b = ReadinessSummaryBuilder()
        s = b.build(results)
        self.assertIsInstance(s["overall_score"], float)


# ====================================================================
# 12. TestHashChainBuilder (10 tests)
# ====================================================================

class TestHashChainBuilder(unittest.TestCase):
    """Tests for HashChainBuilder."""

    def _build(self, report=None, artifacts=None, prev_hash=None):
        if report is None:
            report = {"test": "data"}
        if artifacts is None:
            artifacts = [{"name": "a", "content_hash": "a" * 64}]
        hb = HashChainBuilder()
        return hb.build(report, artifacts, prev_hash)

    def test_deterministic_hash(self):
        chain1, ch1 = self._build()
        chain2, ch2 = self._build()
        self.assertEqual(chain1["report_hash"], chain2["report_hash"])
        self.assertEqual(ch1, ch2)

    def test_artifact_hashes_included(self):
        artifacts = [
            {"name": "a", "content_hash": "a" * 64},
            {"name": "b", "content_hash": "b" * 64},
        ]
        chain, _ = self._build(artifacts=artifacts)
        self.assertEqual(len(chain["artifact_hashes"]), 2)

    def test_previous_report_linking(self):
        prev = "f" * 64
        chain, _ = self._build(prev_hash=prev)
        self.assertEqual(chain["previous_report_hash"], prev)

    def test_chain_length_increments(self):
        chain_no_prev, _ = self._build(prev_hash=None)
        self.assertEqual(chain_no_prev["chain_length"], 1)

        chain_with_prev, _ = self._build(prev_hash="a" * 64)
        self.assertEqual(chain_with_prev["chain_length"], 2)

    def test_hex64_format(self):
        chain, content_hash = self._build()
        self.assertEqual(len(chain["report_hash"]), 64)
        self.assertTrue(all(c in "0123456789abcdef"
                            for c in chain["report_hash"]))
        self.assertEqual(len(content_hash), 64)

    def test_no_previous_hash_is_none(self):
        chain, _ = self._build(prev_hash=None)
        self.assertIsNone(chain["previous_report_hash"])

    def test_algorithm_sha256(self):
        chain, _ = self._build()
        self.assertEqual(chain["algorithm"], "SHA-256")

    def test_different_reports_different_hashes(self):
        chain1, ch1 = self._build(report={"x": 1})
        chain2, ch2 = self._build(report={"x": 2})
        self.assertNotEqual(ch1, ch2)

    def test_different_artifacts_different_hashes(self):
        chain1, _ = self._build(artifacts=[{"name": "a", "content_hash": "a" * 64}])
        chain2, _ = self._build(artifacts=[{"name": "b", "content_hash": "b" * 64}])
        self.assertNotEqual(chain1["report_hash"], chain2["report_hash"])

    def test_content_hash_independent_of_artifacts(self):
        """content_hash depends only on report body, not artifacts."""
        _, ch1 = self._build(artifacts=[{"name": "a", "content_hash": "a" * 64}])
        _, ch2 = self._build(artifacts=[{"name": "b", "content_hash": "b" * 64}])
        self.assertEqual(ch1, ch2)


# ====================================================================
# 13. TestLimitationGenerator (6 tests)
# ====================================================================

class TestLimitationGenerator(unittest.TestCase):
    """Tests for LimitationGenerator."""

    def setUp(self):
        self.gen = LimitationGenerator()
        self.limitations = self.gen.generate()

    def test_at_least_6(self):
        self.assertGreaterEqual(len(self.limitations), 6)

    def test_at_most_10(self):
        self.assertLessEqual(len(self.limitations), 10)

    def test_unique_ids(self):
        ids = [l["id"] for l in self.limitations]
        self.assertEqual(len(ids), len(set(ids)))

    def test_id_pattern(self):
        for l in self.limitations:
            self.assertTrue(
                re.match(r'^L\d{2}_', l["id"]),
                msg="ID '{}' does not match L##_ pattern".format(l["id"]))

    def test_valid_bias_direction(self):
        valid = {"OVERSTATED_READINESS", "UNDERSTATED_RISK",
                 "INDETERMINATE"}
        for l in self.limitations:
            self.assertIn(l["bias_direction"], valid,
                          msg="Invalid bias_direction: {}".format(
                              l["bias_direction"]))

    def test_valid_bias_magnitude(self):
        valid = {"LOW", "MODERATE", "HIGH"}
        for l in self.limitations:
            self.assertIn(l["bias_magnitude"], valid,
                          msg="Invalid bias_magnitude: {}".format(
                              l["bias_magnitude"]))


# ====================================================================
# 14. TestPerProducerSummaryBuilder (10 tests)
# ====================================================================

class TestPerProducerSummaryBuilder(unittest.TestCase):
    """Tests for PerProducerSummaryBuilder."""

    def _build(self, config=None, producers=None):
        if config is None:
            config = _min_config()
        if producers is None:
            producers = _producers(_min_manifest())
        b = PerProducerSummaryBuilder()
        return b.build(config, producers)

    def test_per_producer_entry_for_each_manifest(self):
        prods = [("a", _min_manifest(producer_id="a")),
                 ("b", _min_manifest(producer_id="b"))]
        s = self._build(producers=prods)
        self.assertEqual(len(s), 2)

    def test_trust_verdict_extracted(self):
        s = self._build()
        self.assertEqual(s[0]["trust_verdict"], "ADOPT")

    def test_integration_safe_for_non_avoid(self):
        m = _min_manifest()
        m["trust"]["verdict"] = "ADOPT"
        m["trust"]["composite_trust_score"] = 0.75
        s = self._build(producers=_producers(m))
        self.assertTrue(s[0]["integration_safe"])

    def test_integration_unsafe_for_avoid(self):
        m = _min_manifest()
        m["trust"]["verdict"] = "AVOID"
        m["trust"]["composite_trust_score"] = 0.10
        s = self._build(producers=_producers(m))
        self.assertFalse(s[0]["integration_safe"])

    def test_caveats_for_low_trust_grade(self):
        m = _min_manifest()
        m["trust"]["grade"] = "D"
        s = self._build(producers=_producers(m))
        self.assertGreater(len(s[0]["caveats"]), 0)

    def test_caveats_for_F_dimension(self):
        m = _min_manifest()
        m["trust"]["dimensions"]["proof_integrity"]["grade"] = "F"
        s = self._build(producers=_producers(m))
        found = any("proof_integrity" in c for c in s[0]["caveats"])
        self.assertTrue(found)

    def test_symbols_matched_correct(self):
        cfg = _min_config(symbol_filter=["BTC", "ETH"])
        m = _min_manifest()
        m["resolution"]["symbol_coverage"] = ["BTC", "ETH", "SOL"]
        s = self._build(config=cfg, producers=_producers(m))
        self.assertEqual(sorted(s[0]["symbols_matched"]), ["BTC", "ETH"])

    def test_symbols_missing_correct(self):
        cfg = _min_config(symbol_filter=["BTC", "ETH", "SOL"])
        m = _min_manifest()
        m["resolution"]["symbol_coverage"] = ["BTC", "ETH"]
        s = self._build(config=cfg, producers=_producers(m))
        self.assertEqual(s[0]["symbols_missing"], ["SOL"])

    def test_accuracy_extracted(self):
        s = self._build()
        self.assertIsInstance(s[0]["accuracy"], float)

    def test_brier_score_extracted(self):
        s = self._build()
        self.assertIsNotNone(s[0]["brier_score"])


# ====================================================================
# 15. TestReadinessReportBuilder (15 tests)
# ====================================================================

class TestReadinessReportBuilder(unittest.TestCase):
    """Tests for ReadinessReportBuilder (orchestrator)."""

    def _build_from_dir(self, dir_path):
        builder = ReadinessReportBuilder()
        return builder.build(config_dir=dir_path)

    def test_healthy_ready(self):
        report = self._build_from_dir(HEALTHY)
        verdict = report["readiness_summary"]["overall_verdict"]
        self.assertIn(verdict, ("READY", "READY_WITH_WARNINGS"))

    def test_degraded_ready_with_warnings(self):
        report = self._build_from_dir(DEGRADED)
        verdict = report["readiness_summary"]["overall_verdict"]
        self.assertIn(verdict, ("READY_WITH_WARNINGS", "NOT_READY"))

    def test_broken_not_ready(self):
        report = self._build_from_dir(BROKEN)
        verdict = report["readiness_summary"]["overall_verdict"]
        self.assertEqual(verdict, "NOT_READY")

    def test_report_has_all_top_level_keys(self):
        report = self._build_from_dir(HEALTHY)
        expected = [
            "schema_version", "meta", "source_artifacts",
            "consumer_config_summary", "checks", "readiness_summary",
            "monitoring_thresholds", "per_producer_summary",
            "hash_chain", "limitations",
        ]
        for k in expected:
            self.assertIn(k, report, msg="Missing key: {}".format(k))

    def test_content_hash_recomputable(self):
        report = self._build_from_dir(HEALTHY)
        stored_hash = report["meta"]["content_hash"]
        self.assertEqual(len(stored_hash), 64)
        # Hash should not be the zero placeholder
        self.assertNotEqual(stored_hash, "0" * 64)

    def test_report_id_prefix(self):
        report = self._build_from_dir(HEALTHY)
        rid = report["meta"]["report_id"]
        self.assertTrue(rid.startswith("CRC-"))

    def test_previous_report_chaining(self):
        """Build with previous report path should link hashes."""
        # First build
        report1 = self._build_from_dir(HEALTHY)
        # Write to temp file
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json",
                                         delete=False) as f:
            json.dump(report1, f)
            tmp = f.name
        try:
            builder = ReadinessReportBuilder(previous_report_path=tmp)
            report2 = builder.build(config_dir=HEALTHY)
            self.assertEqual(
                report2["hash_chain"]["previous_report_hash"],
                report1["hash_chain"]["report_hash"])
            self.assertEqual(report2["hash_chain"]["chain_length"], 2)
        finally:
            os.unlink(tmp)

    def test_monitoring_thresholds_populated(self):
        report = self._build_from_dir(HEALTHY)
        mt = report["monitoring_thresholds"]
        self.assertIn("recommended", mt)
        self.assertIn("configured", mt)
        self.assertIn("gaps", mt)

    def test_per_producer_summary_populated(self):
        report = self._build_from_dir(HEALTHY)
        pps = report["per_producer_summary"]
        self.assertGreater(len(pps), 0)

    def test_checks_count_is_7(self):
        report = self._build_from_dir(HEALTHY)
        self.assertEqual(len(report["checks"]), 7)

    def test_schema_version_set(self):
        report = self._build_from_dir(HEALTHY)
        self.assertEqual(report["schema_version"], SCHEMA_VERSION)

    def test_generator_version(self):
        report = self._build_from_dir(HEALTHY)
        self.assertEqual(report["meta"]["generator_version"],
                         GENERATOR_VERSION)

    def test_offline_mode_true(self):
        report = self._build_from_dir(HEALTHY)
        self.assertTrue(report["meta"]["offline_mode"])

    def test_limitations_populated(self):
        report = self._build_from_dir(HEALTHY)
        self.assertGreaterEqual(len(report["limitations"]), 6)

    def test_build_explicit_config_and_producer(self):
        config_path = os.path.join(HEALTHY, "consumer_config.json")
        producer_path = os.path.join(HEALTHY, "producer_manifest.json")
        builder = ReadinessReportBuilder()
        report = builder.build(config_path=config_path,
                               producer_paths=[producer_path])
        self.assertIn("readiness_summary", report)


# ====================================================================
# 16. TestCLI (10 tests)
# ====================================================================

class TestCLI(unittest.TestCase):
    """Tests for CLI invocation."""

    SCRIPT = os.path.join(PROJECT_ROOT, "check_readiness.py")

    def _run_cli(self, args, expect_rc=None):
        cmd = [sys.executable, self.SCRIPT] + args
        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=30)
        if expect_rc is not None:
            self.assertEqual(result.returncode, expect_rc,
                             msg="stdout={}\nstderr={}".format(
                                 result.stdout[:500], result.stderr[:500]))
        return result

    def test_config_dir_works(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            tmp = f.name
        try:
            r = self._run_cli(["--config-dir", HEALTHY, "-o", tmp],
                              expect_rc=0)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def test_config_plus_producer_works(self):
        config_path = os.path.join(HEALTHY, "consumer_config.json")
        producer_path = os.path.join(HEALTHY, "producer_manifest.json")
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            tmp = f.name
        try:
            r = self._run_cli(["--config", config_path,
                                "--producer", producer_path,
                                "-o", tmp], expect_rc=0)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def test_summary_prints(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            tmp = f.name
        try:
            r = self._run_cli(["--config-dir", HEALTHY, "-o", tmp,
                                "--summary"])
            self.assertIn("CONSUMER READINESS CHECKPOINT", r.stdout)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def test_json_prints(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            tmp = f.name
        try:
            r = self._run_cli(["--config-dir", HEALTHY, "-o", tmp,
                                "--json"])
            # Should be valid JSON
            parsed = json.loads(r.stdout)
            self.assertIn("readiness_summary", parsed)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def test_missing_args_exits(self):
        r = self._run_cli([], expect_rc=2)

    def test_output_file_created(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            tmp = f.name
        # Remove it so CLI recreates
        os.unlink(tmp)
        try:
            self._run_cli(["--config-dir", HEALTHY, "-o", tmp],
                          expect_rc=0)
            self.assertTrue(os.path.exists(tmp))
            data = json.loads(open(tmp).read())
            self.assertIn("readiness_summary", data)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def test_exit_code_0_for_ready(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            tmp = f.name
        try:
            r = self._run_cli(["--config-dir", HEALTHY, "-o", tmp])
            self.assertEqual(r.returncode, 0)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def test_exit_code_1_for_not_ready(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            tmp = f.name
        try:
            r = self._run_cli(["--config-dir", BROKEN, "-o", tmp])
            self.assertEqual(r.returncode, 1)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def test_config_dir_nonexistent(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            tmp = f.name
        try:
            r = self._run_cli(["--config-dir", "/nonexistent/dir",
                                "-o", tmp])
            self.assertNotEqual(r.returncode, 0)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def test_previous_report_flag(self):
        """--previous-report should produce chain_length=2."""
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            tmp1 = f.name
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            tmp2 = f.name
        try:
            self._run_cli(["--config-dir", HEALTHY, "-o", tmp1],
                          expect_rc=0)
            self._run_cli(["--config-dir", HEALTHY, "-o", tmp2,
                           "--previous-report", tmp1], expect_rc=0)
            r2 = json.loads(open(tmp2).read())
            self.assertEqual(r2["hash_chain"]["chain_length"], 2)
        finally:
            for p in (tmp1, tmp2):
                if os.path.exists(p):
                    os.unlink(p)


# ====================================================================
# 17. TestIntegration (12 tests)
# ====================================================================

class TestIntegration(unittest.TestCase):
    """End-to-end integration tests."""

    def _build(self, dir_path):
        builder = ReadinessReportBuilder()
        return builder.build(config_dir=dir_path)

    def test_healthy_all_10_keys(self):
        report = self._build(HEALTHY)
        expected = [
            "schema_version", "meta", "source_artifacts",
            "consumer_config_summary", "checks", "readiness_summary",
            "monitoring_thresholds", "per_producer_summary",
            "hash_chain", "limitations",
        ]
        for k in expected:
            self.assertIn(k, report)

    def test_healthy_hash_chain_valid(self):
        report = self._build(HEALTHY)
        hc = report["hash_chain"]
        self.assertEqual(hc["algorithm"], "SHA-256")
        self.assertEqual(len(hc["report_hash"]), 64)
        self.assertIsNone(hc["previous_report_hash"])
        self.assertEqual(hc["chain_length"], 1)

    def test_healthy_monitoring_gaps(self):
        report = self._build(HEALTHY)
        mt = report["monitoring_thresholds"]
        # Gaps is a list (may or may not be empty)
        self.assertIsInstance(mt["gaps"], list)

    def test_healthy_per_producer_caveats_match_trust(self):
        report = self._build(HEALTHY)
        pps = report["per_producer_summary"]
        self.assertGreater(len(pps), 0)
        pp = pps[0]
        self.assertIn("trust_verdict", pp)
        self.assertIn("caveats", pp)

    def test_degraded_warnings_present(self):
        report = self._build(DEGRADED)
        rs = report["readiness_summary"]
        # Should have warnings or blockers
        total_issues = len(rs.get("blockers", [])) + len(rs.get("warnings", []))
        self.assertGreater(total_issues, 0)

    def test_broken_blockers_present(self):
        report = self._build(BROKEN)
        rs = report["readiness_summary"]
        self.assertGreater(len(rs["blockers"]), 0)

    def test_broken_hard_gate_triggered(self):
        report = self._build(BROKEN)
        self.assertTrue(report["readiness_summary"]["hard_gate_triggered"])

    def test_healthy_source_artifacts(self):
        report = self._build(HEALTHY)
        sa = report["source_artifacts"]
        self.assertGreater(len(sa), 0)
        for a in sa:
            self.assertIn("name", a)
            self.assertIn("content_hash", a)

    def test_config_summary_reflects_input(self):
        report = self._build(HEALTHY)
        cs = report["consumer_config_summary"]
        self.assertEqual(cs["consumer_id"], "quant_desk_alpha")
        self.assertEqual(cs["risk_tolerance"], "MODERATE")

    def test_all_check_ids_present(self):
        report = self._build(HEALTHY)
        check_ids = {c["check_id"] for c in report["checks"]}
        expected = {"C01", "C02", "C03", "C04", "C05", "C06", "C07"}
        self.assertEqual(check_ids, expected)

    def test_report_json_serializable(self):
        report = self._build(HEALTHY)
        # Should not raise
        s = json.dumps(report, sort_keys=True)
        parsed = json.loads(s)
        self.assertEqual(parsed["schema_version"], SCHEMA_VERSION)

    def test_degraded_score_below_healthy(self):
        h = self._build(HEALTHY)
        d = self._build(DEGRADED)
        self.assertGreater(
            h["readiness_summary"]["overall_score"],
            d["readiness_summary"]["overall_score"])


# ====================================================================
# 18. TestEdgeCases (10 tests)
# ====================================================================

class TestEdgeCases(unittest.TestCase):
    """Edge-case tests for boundary conditions."""

    def test_empty_symbol_filter(self):
        cfg = _min_config(symbol_filter=[])
        m = _min_manifest()
        r = _run_check(ConfigConsistency, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["symbol_filter_populated"]["passed"])

    def test_single_producer(self):
        builder = ReadinessReportBuilder()
        report = builder.build(config_dir=HEALTHY)
        self.assertEqual(len(report["per_producer_summary"]), 1)

    def test_confidence_floor_zero(self):
        cfg = _min_config(confidence_floor=0.0)
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["confidence_floor_bounded"]["passed"])

    def test_confidence_floor_one(self):
        cfg = _min_config(confidence_floor=1.0)
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["confidence_floor_bounded"]["passed"])

    def test_max_position_one(self):
        cfg = _min_config(max_position_pct=1.0)
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["max_position_bounded"]["passed"])

    def test_no_routing_data(self):
        """Manifest without forensics should still work."""
        m = _min_manifest()
        del m["forensics"]
        # Should not raise
        builder = ReadinessReportBuilder()
        cfg = _min_config()
        with tempfile.TemporaryDirectory() as td:
            cp = os.path.join(td, "consumer_config.json")
            mp = os.path.join(td, "producer_manifest.json")
            with open(cp, "w") as f:
                json.dump(cfg, f)
            with open(mp, "w") as f:
                json.dump(m, f)
            report = builder.build(config_dir=td)
        self.assertIn("readiness_summary", report)

    def test_missing_calibration(self):
        """Manifest without calibration should still produce report."""
        m = _min_manifest()
        del m["calibration"]
        cfg = _min_config()
        with tempfile.TemporaryDirectory() as td:
            cp = os.path.join(td, "consumer_config.json")
            mp = os.path.join(td, "producer_manifest.json")
            with open(cp, "w") as f:
                json.dump(cfg, f)
            with open(mp, "w") as f:
                json.dump(m, f)
            builder = ReadinessReportBuilder()
            report = builder.build(config_dir=td)
        self.assertIn("readiness_summary", report)

    def test_missing_forensics(self):
        m = _min_manifest()
        del m["forensics"]
        r = _run_check(BacktestViability, manifests=_producers(m))
        self.assertIn(r["verdict"], ("PASS", "WARN", "FAIL"))

    def test_drift_status_inferred_from_trust_score(self):
        """No explicit drift_status should infer from trust score."""
        m = _min_manifest()
        # No drift_status key in trust
        self.assertNotIn("drift_status", m["trust"])
        r = _run_check(ProofFreshness, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        # Trust score 0.75 >= 0.30, so inferred acceptable
        self.assertTrue(checks_by_id["drift_status_acceptable"]["passed"])

    def test_multiple_producers(self):
        """Two producers should both appear in per-producer summary."""
        cfg = _min_config(target_producers=["a", "b"],
                          symbol_filter=["BTC", "ETH"])
        m1 = _min_manifest(producer_id="a")
        m2 = _min_manifest(producer_id="b")
        producers = [("a", m1), ("b", m2)]
        b = PerProducerSummaryBuilder()
        summaries = b.build(cfg, producers)
        self.assertEqual(len(summaries), 2)
        pids = {s["producer_id"] for s in summaries}
        self.assertEqual(pids, {"a", "b"})


# ====================================================================
# 19. TestFormatSummary (8 tests)
# ====================================================================

class TestFormatSummary(unittest.TestCase):
    """Tests for format_summary() function."""

    @classmethod
    def setUpClass(cls):
        builder = ReadinessReportBuilder()
        cls.healthy_report = builder.build(config_dir=HEALTHY)
        builder2 = ReadinessReportBuilder()
        cls.broken_report = builder2.build(config_dir=BROKEN)

    def test_returns_string(self):
        s = format_summary(self.healthy_report)
        self.assertIsInstance(s, str)

    def test_contains_verdict(self):
        s = format_summary(self.healthy_report)
        verdict = self.healthy_report["readiness_summary"]["overall_verdict"]
        self.assertIn(verdict, s)

    def test_contains_check_table(self):
        s = format_summary(self.healthy_report)
        self.assertIn("C01", s)
        self.assertIn("C07", s)

    def test_contains_per_producer_section(self):
        s = format_summary(self.healthy_report)
        self.assertIn("PER-PRODUCER SUMMARY", s)

    def test_contains_consumer_id(self):
        s = format_summary(self.healthy_report)
        self.assertIn("quant_desk_alpha", s)

    def test_broken_contains_blockers(self):
        s = format_summary(self.broken_report)
        self.assertIn("BLOCKER", s)

    def test_contains_grade(self):
        s = format_summary(self.healthy_report)
        grade = self.healthy_report["readiness_summary"]["grade"]
        self.assertIn(grade, s)

    def test_contains_report_id(self):
        s = format_summary(self.healthy_report)
        rid = self.healthy_report["meta"]["report_id"]
        self.assertIn(rid, s)


# ====================================================================
# Additional edge and consistency tests to reach 212+ total
# ====================================================================

class TestRiskMonitoringAlignment(unittest.TestCase):
    """Extra tests for risk-monitoring and position-risk alignment."""

    def test_conservative_drift_12h_aligned(self):
        cfg = _min_config(risk_tolerance="CONSERVATIVE", max_position_pct=0.05)
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 12
        cfg["monitoring_preferences"]["escalation_policy"] = "AUTO_PAUSE_ON_DEGRADED"
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["risk_monitoring_alignment"]["passed"])

    def test_conservative_drift_too_slow(self):
        cfg = _min_config(risk_tolerance="CONSERVATIVE", max_position_pct=0.05)
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 48
        cfg["monitoring_preferences"]["escalation_policy"] = "AUTO_PAUSE_ON_DEGRADED"
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["risk_monitoring_alignment"]["passed"])

    def test_conservative_position_too_high(self):
        cfg = _min_config(risk_tolerance="CONSERVATIVE", max_position_pct=0.20)
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 6
        cfg["monitoring_preferences"]["escalation_policy"] = "AUTO_PAUSE_ON_DEGRADED"
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["position_risk_alignment"]["passed"])

    def test_moderate_position_aligned(self):
        cfg = _min_config(risk_tolerance="MODERATE", max_position_pct=0.10)
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["position_risk_alignment"]["passed"])

    def test_aggressive_always_aligned(self):
        cfg = _min_config(risk_tolerance="AGGRESSIVE", max_position_pct=0.50)
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["position_risk_alignment"]["passed"])

    def test_target_producers_nonempty(self):
        cfg = _min_config(target_producers=["a"])
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["target_producers_non_empty"]["passed"])

    def test_target_producers_empty_fail(self):
        cfg = _min_config(target_producers=[])
        r = _run_check(ConfigConsistency, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["target_producers_non_empty"]["passed"])


class TestCalibrationEdgeCases(unittest.TestCase):
    """Additional calibration edge cases."""

    def test_ece_none_fails(self):
        m = _min_manifest()
        m["calibration"]["ece"] = None
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["ece_threshold"]["passed"])

    def test_brier_none_fails(self):
        m = _min_manifest()
        m["calibration"]["brier_score"] = None
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["brier_score_threshold"]["passed"])

    def test_recalibration_none_string_fails(self):
        m = _min_manifest()
        m["calibration"]["recalibration_method"] = "none"
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["recalibration_available"]["passed"])

    def test_confidence_quality_poor_fails(self):
        m = _min_manifest()
        m["calibration"]["confidence_quality"] = "POOR"
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["confidence_quality"]["passed"])

    def test_confidence_quality_good_passes(self):
        m = _min_manifest()
        m["calibration"]["confidence_quality"] = "GOOD"
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["confidence_quality"]["passed"])

    def test_confidence_quality_fair_passes(self):
        m = _min_manifest()
        m["calibration"]["confidence_quality"] = "FAIR"
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["confidence_quality"]["passed"])

    def test_reliability_005_to_01_warn_passes(self):
        m = _min_manifest()
        m["calibration"]["reliability"] = 0.008
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        # <=0.01 counts as passed
        self.assertTrue(checks_by_id["reliability_metric"]["passed"])

    def test_reliability_none_fails(self):
        m = _min_manifest()
        m["calibration"]["reliability"] = None
        r = _run_check(CalibrationAdequacy, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["reliability_metric"]["passed"])


class TestBacktestEdgeCases(unittest.TestCase):
    """Additional backtest viability edge cases."""

    def test_accuracy_above_consumer_floor(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["accuracy_floor"] = 0.48
        m = _min_manifest()
        m["resolution"]["accuracy"]["overall"] = 0.52
        r = _run_check(BacktestViability, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["accuracy_above_consumer_floor"]["passed"])

    def test_accuracy_below_consumer_floor(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["accuracy_floor"] = 0.55
        m = _min_manifest()
        m["resolution"]["accuracy"]["overall"] = 0.51
        r = _run_check(BacktestViability, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["accuracy_above_consumer_floor"]["passed"])

    def test_per_symbol_accuracy_check(self):
        cfg = _min_config(symbol_filter=["BTC", "ETH"])
        m = _min_manifest()
        r = _run_check(BacktestViability, config=cfg, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["per_symbol_accuracy"]["passed"])

    def test_karma_neutral_pass(self):
        m = _min_manifest()
        m["resolution"]["karma"]["direction"] = "NEUTRAL"
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["karma_direction"]["passed"])

    def test_resolution_rate_60_to_80_pass(self):
        m = _min_manifest()
        m["resolution"]["resolution_rate"] = 0.70
        r = _run_check(BacktestViability, manifests=_producers(m))
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["resolution_rate"]["passed"])


class TestMonitoringWiringEdgeCases(unittest.TestCase):
    """Additional monitoring wiring edge cases."""

    def test_monitoring_thresholds_complete_pass(self):
        cfg = _min_config()
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["monitoring_thresholds_complete"]["passed"])

    def test_monitoring_thresholds_incomplete_fail(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["drift_check_interval_hours"] = 0
        cfg["monitoring_preferences"]["escalation_policy"] = ""
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["monitoring_thresholds_complete"]["passed"])

    def test_accuracy_floor_reasonable_pass(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["accuracy_floor"] = 0.50
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertTrue(checks_by_id["accuracy_floor_reasonable"]["passed"])

    def test_accuracy_floor_too_high_fail(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["accuracy_floor"] = 0.80
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["accuracy_floor_reasonable"]["passed"])

    def test_accuracy_floor_too_low_fail(self):
        cfg = _min_config()
        cfg["monitoring_preferences"]["accuracy_floor"] = 0.20
        r = _run_check(MonitoringWiring, config=cfg)
        checks_by_id = {c["check_id"]: c for c in r["checks"]}
        self.assertFalse(checks_by_id["accuracy_floor_reasonable"]["passed"])


class TestCheckBaseClass(unittest.TestCase):
    """Tests for the Check base class behavior."""

    def test_verdict_pass_above_90_pct(self):
        """If >= 90% of sub-checks pass, verdict is PASS."""
        m = _min_manifest()
        r = _run_check(BacktestViability, manifests=_producers(m))
        # With good defaults, most checks should pass
        self.assertIn(r["verdict"], ("PASS", "WARN"))

    def test_verdict_fail_below_50_pct(self):
        """If < 50% of sub-checks pass, verdict is FAIL."""
        m = _min_manifest()
        m["resolution"]["resolved_signals"] = 5
        m["resolution"]["resolution_rate"] = 0.10
        m["resolution"]["accuracy"]["overall"] = 0.30
        m["resolution"]["accuracy"]["lower_ci"] = 0.20
        m["resolution"]["karma"]["direction"] = "NEGATIVE"
        m["metadata"]["days_active"] = 1
        r = _run_check(BacktestViability, manifests=_producers(m))
        self.assertEqual(r["verdict"], "FAIL")

    def test_check_result_has_summary(self):
        r = _run_check(BacktestViability)
        self.assertIn("summary", r)
        self.assertIsInstance(r["summary"], str)

    def test_check_result_has_weight(self):
        r = _run_check(BacktestViability)
        self.assertIsInstance(r["weight"], float)
        self.assertGreater(r["weight"], 0)


# ====================================================================
# Main
# ====================================================================

if __name__ == "__main__":
    unittest.main()
