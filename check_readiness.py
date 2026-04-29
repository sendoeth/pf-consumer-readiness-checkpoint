#!/usr/bin/env python3
"""
Consumer Readiness Checkpoint — evaluates whether a prospective consumer's
integration config is safe to adopt NOW, without requiring live connectivity.

Runs 7 deterministic checks against consumer config + offline producer
artifacts and emits a dated READY / READY_WITH_WARNINGS / NOT_READY report
with per-check remediation, monitoring threshold recommendations, and
SHA-256 hash chain.

Zero external dependencies — Python 3.8+ stdlib only.

Usage:
    python3 check_readiness.py \
        --config-dir consumer_fixtures/healthy_config/ \
        -o consumer_readiness_report.json --summary
    # OR
    python3 check_readiness.py \
        --config consumer_fixtures/healthy_config/consumer_config.json \
        --producer consumer_fixtures/healthy_config/producer_manifest.json \
        -o consumer_readiness_report.json --summary
"""

import argparse
import copy
import hashlib
import json
import math
import os
import re
import sys
from datetime import datetime, timezone


# =========================================================================
# Constants
# =========================================================================

GENERATOR_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0.0"

CHECK_WEIGHTS = {
    "C01": 0.20,  # Trust Pre-Check
    "C02": 0.15,  # Backtest Viability
    "C03": 0.15,  # Calibration Adequacy
    "C04": 0.15,  # Monitoring Wiring
    "C05": 0.15,  # Configuration Consistency
    "C06": 0.10,  # Volume Sufficiency
    "C07": 0.10,  # Proof Freshness
}

HARD_GATES = {"C01"}  # Trust AVOID = hard gate

VERDICT_SCORES = {"PASS": 1.0, "WARN": 0.6, "FAIL": 0.0}
GRADE_THRESHOLDS = {"A": 0.85, "B": 0.70, "C": 0.50, "D": 0.30, "F": 0.0}

VALID_RISK_TOLERANCES = ["CONSERVATIVE", "MODERATE", "AGGRESSIVE"]
VALID_INTEGRATION_MODES = ["MANUAL", "SEMI_AUTOMATED", "AUTOMATED"]
VALID_ESCALATION_POLICIES = ["AUTO_PAUSE_ON_DEGRADED", "MANUAL_REVIEW", "ALERT_ONLY"]
VALID_TRUST_VERDICTS = ["ADOPT", "ADOPT_WITH_CAVEATS", "WAIT", "AVOID"]


# =========================================================================
# Helpers
# =========================================================================

def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_str(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _sha256_dict(d):
    raw = json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_get(d, *keys, default=None):
    current = d
    for k in keys:
        if isinstance(current, dict):
            current = current.get(k, default)
        else:
            return default
    return current


def _score_to_grade(score):
    for g in ["A", "B", "C", "D"]:
        if score >= GRADE_THRESHOLDS[g]:
            return g
    return "F"


def _is_semver(s):
    return bool(re.match(r'^\d+\.\d+\.\d+$', str(s)))


def _parse_iso(s):
    if not s or not isinstance(s, str):
        return None
    try:
        cleaned = s.replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned)
    except (ValueError, TypeError):
        return None


def _load_json(path):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


def _report_id(content_hash):
    return "CRC-{}".format(content_hash[:12].upper())


# =========================================================================
# ConfigLoader
# =========================================================================

class ConfigLoader:
    """Discovers and loads consumer config + producer manifest(s)."""

    ARTIFACT_PATTERNS = {
        "consumer_config": ["consumer_config.json", "config.json"],
        "producer_manifest": ["producer_manifest.json", "manifest.json"],
    }

    def __init__(self):
        self.config = None
        self.producer_manifests = []   # list of (producer_id, manifest_dict)
        self.source_artifacts = []

    def load_from_directory(self, dir_path):
        """Discover consumer config + producer manifests in a directory."""
        if not os.path.isdir(dir_path):
            raise FileNotFoundError(
                "Config directory not found: {}".format(dir_path))

        files = os.listdir(dir_path)

        # Load consumer config
        for pattern in self.ARTIFACT_PATTERNS["consumer_config"]:
            if pattern in files:
                full_path = os.path.join(dir_path, pattern)
                data = _load_json(full_path)
                if data is not None:
                    self.config = data
                    self.source_artifacts.append({
                        "name": "consumer_config",
                        "path": full_path,
                        "content_hash": _sha256_file(full_path),
                    })
                break

        if self.config is None:
            raise FileNotFoundError(
                "No consumer_config.json found in {}".format(dir_path))

        # Load producer manifests from same directory
        for pattern in self.ARTIFACT_PATTERNS["producer_manifest"]:
            if pattern in files:
                full_path = os.path.join(dir_path, pattern)
                data = _load_json(full_path)
                if data is not None:
                    pid = _safe_get(data, "producer_id", default="unknown")
                    self.producer_manifests.append((pid, data))
                    self.source_artifacts.append({
                        "name": "producer_manifest_{}".format(pid),
                        "path": full_path,
                        "content_hash": _sha256_file(full_path),
                    })
                break

        # If config references target_producers, look for sibling dirs
        targets = _safe_get(self.config, "target_producers", default=[]) or []
        loaded_pids = set(pid for pid, _ in self.producer_manifests)
        parent = os.path.dirname(os.path.abspath(dir_path))
        for target in targets:
            if target in loaded_pids:
                continue
            # Try sibling directory named after the producer
            sibling = os.path.join(parent, target)
            if os.path.isdir(sibling):
                for pattern in self.ARTIFACT_PATTERNS["producer_manifest"]:
                    manifest_path = os.path.join(sibling, pattern)
                    if os.path.exists(manifest_path):
                        data = _load_json(manifest_path)
                        if data is not None:
                            pid = _safe_get(data, "producer_id",
                                            default=target)
                            self.producer_manifests.append((pid, data))
                            self.source_artifacts.append({
                                "name": "producer_manifest_{}".format(pid),
                                "path": manifest_path,
                                "content_hash": _sha256_file(manifest_path),
                            })
                        break

    def load_config(self, config_path):
        """Load a specific consumer_config.json."""
        if not os.path.exists(config_path):
            raise FileNotFoundError(
                "Config not found: {}".format(config_path))
        data = _load_json(config_path)
        if data is None:
            raise ValueError(
                "Failed to parse config: {}".format(config_path))
        self.config = data
        self.source_artifacts.append({
            "name": "consumer_config",
            "path": config_path,
            "content_hash": _sha256_file(config_path),
        })

    def load_producer(self, manifest_path):
        """Load a specific producer manifest."""
        if not os.path.exists(manifest_path):
            raise FileNotFoundError(
                "Manifest not found: {}".format(manifest_path))
        data = _load_json(manifest_path)
        if data is None:
            raise ValueError(
                "Failed to parse manifest: {}".format(manifest_path))
        pid = _safe_get(data, "producer_id", default="unknown")
        self.producer_manifests.append((pid, data))
        self.source_artifacts.append({
            "name": "producer_manifest_{}".format(pid),
            "path": manifest_path,
            "content_hash": _sha256_file(manifest_path),
        })

    def get_source_artifacts(self):
        return self.source_artifacts


# =========================================================================
# Check Base
# =========================================================================

class Check:
    """Base class for readiness checks."""

    check_id = "C00"
    check_name = "Base Check"
    hard_gate = False

    def __init__(self, config, producer_manifests):
        self.config = config             # consumer_config dict
        self.producers = producer_manifests  # list of (pid, manifest) tuples
        self.checks = []

    def _check(self, check_id, passed, detail, remediation=None):
        self.checks.append({
            "check_id": check_id,
            "passed": passed,
            "detail": detail,
            "remediation": remediation,
        })

    def run(self):
        """Run all sub-checks and return check result."""
        self.evaluate()
        passed = sum(1 for c in self.checks if c["passed"])
        total = len(self.checks) if self.checks else 1
        score = passed / total

        if score >= 0.90:
            verdict = "PASS"
        elif score >= 0.50:
            verdict = "WARN"
        else:
            verdict = "FAIL"

        # Hard gate override for C01: any AVOID verdict = FAIL
        if self.check_id == "C01" and self._has_avoid_verdict():
            verdict = "FAIL"

        return {
            "check_id": self.check_id,
            "check_name": self.check_name,
            "verdict": verdict,
            "hard_gate": self.hard_gate,
            "score": round(score, 4),
            "weight": CHECK_WEIGHTS[self.check_id],
            "checks": self.checks,
            "summary": self._summary(verdict, passed, total),
        }

    def _has_avoid_verdict(self):
        return False

    def _summary(self, verdict, passed, total):
        return "{}: {} ({}/{} checks passed)".format(
            self.check_name, verdict, passed, total)

    def evaluate(self):
        raise NotImplementedError


# =========================================================================
# C01: Trust Pre-Check (HARD GATE)
# =========================================================================

class TrustPreCheck(Check):
    """Evaluates whether each target producer's trust score is acceptable
    for the consumer's risk tolerance."""

    check_id = "C01"
    check_name = "Trust Pre-Check"
    hard_gate = True

    RISK_THRESHOLDS = {
        "CONSERVATIVE": 0.65,
        "MODERATE": 0.55,
        "AGGRESSIVE": 0.40,
    }

    EXPECTED_DIMENSIONS = [
        "operational_health", "proof_integrity", "schema_compliance",
        "consumption_track_record", "artifact_currency",
    ]

    def _has_avoid_verdict(self):
        for pid, manifest in self.producers:
            tv = _safe_get(manifest, "trust", "verdict", default="")
            if tv == "AVOID":
                return True
        return False

    def evaluate(self):
        risk_tol = _safe_get(self.config, "risk_tolerance", default="MODERATE")
        threshold = self.RISK_THRESHOLDS.get(risk_tol, 0.55)

        if not self.producers:
            self._check("producer_trust_available", False,
                        "No producer manifests loaded.",
                        "Provide at least one producer_manifest.json.")
            return

        # --- producer_trust_available ---
        all_have_trust = True
        for pid, manifest in self.producers:
            has_trust = _safe_get(manifest, "trust") is not None
            if not has_trust:
                all_have_trust = False
        self._check(
            "producer_trust_available", all_have_trust,
            "All target producers have trust data."
            if all_have_trust else
            "Some target producers missing trust data.",
            "Ensure each producer manifest includes a 'trust' section "
            "with verdict, composite_trust_score, and dimensions."
            if not all_have_trust else None)

        # --- trust_verdict_acceptable (HARD GATE) ---
        avoid_producers = []
        for pid, manifest in self.producers:
            tv = _safe_get(manifest, "trust", "verdict", default="")
            if tv == "AVOID":
                avoid_producers.append(pid)
        no_avoid = len(avoid_producers) == 0
        if no_avoid:
            self._check("trust_verdict_acceptable", True,
                        "No producers have AVOID verdict.")
        else:
            risk_factors = []
            for pid in avoid_producers:
                for p, m in self.producers:
                    if p == pid:
                        rf = _safe_get(m, "trust", "risk_factors", default=0)
                        risk_factors.append(str(rf))
            self._check(
                "trust_verdict_acceptable", False,
                "Producer(s) with AVOID verdict: {}".format(
                    ", ".join(avoid_producers)),
                "Producer '{}' has trust verdict AVOID. Do not integrate. "
                "Wait for producer to address risk factors ({}).".format(
                    avoid_producers[0],
                    "{} risk factors".format(risk_factors[0])
                    if risk_factors else "unknown risk factors"))

        # --- trust_score_vs_risk_tolerance ---
        all_above = True
        below_details = []
        for pid, manifest in self.producers:
            score = _safe_get(manifest, "trust", "composite_trust_score",
                              default=0) or 0
            if score < threshold:
                all_above = False
                below_details.append(
                    "'{}' trust score {:.3f} < {} threshold {:.2f}".format(
                        pid, score, risk_tol, threshold))
        self._check(
            "trust_score_vs_risk_tolerance", all_above,
            "All producers meet {} trust threshold ({:.2f}).".format(
                risk_tol, threshold)
            if all_above else
            "Trust score below threshold: {}".format(
                "; ".join(below_details)),
            "Trust score {:.2f} below {} threshold {:.2f}. Consider "
            "MODERATE risk tolerance or wait for producer improvement.".format(
                _safe_get(self.producers[0][1], "trust",
                          "composite_trust_score", default=0) or 0,
                risk_tol, threshold)
            if not all_above else None)

        # --- risk_factor_assessment ---
        max_high = 0
        total_risk_factors = 0
        for pid, manifest in self.producers:
            rf = _safe_get(manifest, "trust", "risk_factors", default=0) or 0
            total_risk_factors += rf
            high = _safe_get(manifest, "trust", "risk_severities", "HIGH",
                             default=0) or 0
            max_high = max(max_high, high)
        if total_risk_factors <= 2:
            self._check("risk_factor_assessment", True,
                        "Risk factors: {} total ({} HIGH). Acceptable.".format(
                            total_risk_factors, max_high))
        elif total_risk_factors <= 4:
            self._check("risk_factor_assessment", True,
                        "Risk factors: {} total ({} HIGH). Elevated but "
                        "manageable.".format(total_risk_factors, max_high))
        else:
            self._check(
                "risk_factor_assessment", False,
                "Risk factors: {} total ({} HIGH). Excessive.".format(
                    total_risk_factors, max_high),
                "Producer has {} risk factors ({} HIGH severity). Review "
                "risk details and consider waiting for mitigation.".format(
                    total_risk_factors, max_high))

        # --- trust_grade_minimum ---
        worst_grade = "A"
        grade_order = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}
        for pid, manifest in self.producers:
            g = _safe_get(manifest, "trust", "grade", default="F")
            if grade_order.get(g, 4) > grade_order.get(worst_grade, 4):
                worst_grade = g
        grade_ok = worst_grade != "F"
        self._check(
            "trust_grade_minimum", grade_ok,
            "Worst trust grade: {} (D or better required).".format(
                worst_grade)
            if grade_ok else
            "Trust grade F detected. Minimum D required.",
            "Producer trust grade is F. Do not integrate until trust "
            "improves to at least D." if not grade_ok else None)

        # --- trust_dimension_coverage ---
        all_covered = True
        missing_dims = []
        for pid, manifest in self.producers:
            dims = _safe_get(manifest, "trust", "dimensions", default={})
            if not isinstance(dims, dict):
                dims = {}
            for dim in self.EXPECTED_DIMENSIONS:
                if dim not in dims:
                    all_covered = False
                    missing_dims.append("'{}' missing '{}'".format(pid, dim))
        self._check(
            "trust_dimension_coverage", all_covered,
            "All 5 trust dimensions present for all producers."
            if all_covered else
            "Missing trust dimensions: {}".format(
                "; ".join(missing_dims[:5])),
            "Ensure trust evaluation covers all 5 dimensions: {}.".format(
                ", ".join(self.EXPECTED_DIMENSIONS))
            if not all_covered else None)

        # --- per_producer_verdict ---
        all_ok = True
        per_producer_details = []
        for pid, manifest in self.producers:
            tv = _safe_get(manifest, "trust", "verdict", default="UNKNOWN")
            ts = _safe_get(manifest, "trust", "composite_trust_score",
                           default=0) or 0
            ok = tv in ("ADOPT", "ADOPT_WITH_CAVEATS") and ts >= threshold
            if not ok:
                all_ok = False
            per_producer_details.append(
                "'{}': {} (score={:.3f})".format(pid, tv, ts))
        self._check(
            "per_producer_verdict", all_ok,
            "Per-producer: {}".format("; ".join(per_producer_details)),
            "One or more producers fail trust pre-check. See individual "
            "details above." if not all_ok else None)


# =========================================================================
# C02: Backtest Viability
# =========================================================================

class BacktestViability(Check):
    """Evaluates whether the producer has enough resolved signal history
    for meaningful backtesting."""

    check_id = "C02"
    check_name = "Backtest Viability"
    hard_gate = False

    def evaluate(self):
        config = self.config
        accuracy_floor = _safe_get(config, "monitoring_preferences",
                                   "accuracy_floor", default=0.48) or 0.48
        symbol_filter = _safe_get(config, "symbol_filter", default=[]) or []

        for pid, manifest in self.producers:
            res = _safe_get(manifest, "resolution", default={})
            resolved = _safe_get(res, "resolved_signals", default=0) or 0
            total = _safe_get(res, "total_signals", default=0) or 0
            resolution_rate = _safe_get(res, "resolution_rate",
                                        default=0) or 0
            accuracy = _safe_get(res, "accuracy", "overall",
                                 default=0) or 0
            lower_ci = _safe_get(res, "accuracy", "lower_ci", default=0) or 0
            upper_ci = _safe_get(res, "accuracy", "upper_ci", default=1) or 1
            days = _safe_get(manifest, "metadata", "days_active",
                             default=0) or 0
            karma_dir = _safe_get(res, "karma", "direction",
                                  default="UNKNOWN")
            sym_coverage = _safe_get(res, "symbol_coverage",
                                     default=[]) or []
            per_symbol = _safe_get(res, "per_symbol", default={}) or {}

            prefix = "{}_".format(pid) if len(self.producers) > 1 else ""

            # resolved_signal_count: PASS >=500, WARN 100-499, FAIL <100
            if resolved >= 500:
                self._check(
                    "{}resolved_signal_count".format(prefix), True,
                    "[{}] Resolved signals: {} (>=500).".format(
                        pid, resolved))
            elif resolved >= 100:
                # 100-499 is WARN level — flag as not-passed so the
                # check-level score reflects the deficiency
                self._check(
                    "{}resolved_signal_count".format(prefix), False,
                    "[{}] Resolved signals: {} (100-499, below 500 "
                    "threshold for full backtest confidence).".format(
                        pid, resolved),
                    "Producer has {} resolved signals (below 500 threshold). "
                    "Backtest results will have wide confidence intervals. "
                    "Wait for more signal history.".format(resolved))
            else:
                self._check(
                    "{}resolved_signal_count".format(prefix), False,
                    "[{}] Resolved signals: {} (<100).".format(pid, resolved),
                    "Producer has {} resolved signals (below 100 minimum). "
                    "Cannot perform meaningful backtest.".format(resolved))

            # resolution_rate
            if resolution_rate >= 0.80:
                self._check(
                    "{}resolution_rate".format(prefix), True,
                    "[{}] Resolution rate: {:.1%} (>=80%).".format(
                        pid, resolution_rate))
            elif resolution_rate >= 0.60:
                self._check(
                    "{}resolution_rate".format(prefix), True,
                    "[{}] Resolution rate: {:.1%} (60-79%, "
                    "acceptable).".format(pid, resolution_rate))
            else:
                self._check(
                    "{}resolution_rate".format(prefix), False,
                    "[{}] Resolution rate: {:.1%} (<60%).".format(
                        pid, resolution_rate),
                    "Resolution rate below 60%. Check attribution windows.")

            # accuracy_above_baseline: accuracy > 0.50, WARN if CI
            # includes 0.50
            if accuracy > 0.50 and lower_ci > 0.50:
                self._check(
                    "{}accuracy_above_baseline".format(prefix), True,
                    "[{}] Accuracy {:.4f} > 0.50 (CI lower bound "
                    "{:.4f} also above baseline).".format(
                        pid, accuracy, lower_ci))
            elif accuracy > 0.50:
                # CI includes 0.50 — not statistically significant
                self._check(
                    "{}accuracy_above_baseline".format(prefix), False,
                    "[{}] Accuracy {:.4f} > 0.50 but CI [{:.4f}, "
                    "{:.4f}] includes 0.50 — edge not statistically "
                    "significant.".format(pid, accuracy, lower_ci,
                                          upper_ci),
                    "Accuracy above 0.50 but confidence interval "
                    "includes random chance. Wait for more signals to "
                    "narrow CI.")
            else:
                self._check(
                    "{}accuracy_above_baseline".format(prefix), False,
                    "[{}] Accuracy {:.4f} <= 0.50 (not better than "
                    "random).".format(pid, accuracy),
                    "Accuracy at or below coin-flip. Producer signals do "
                    "not demonstrate predictive edge.")

            # accuracy_above_consumer_floor
            above_floor = accuracy >= accuracy_floor
            self._check(
                "{}accuracy_above_consumer_floor".format(prefix),
                above_floor,
                "[{}] Accuracy {:.4f} {} consumer floor {:.2f}.".format(
                    pid, accuracy,
                    ">=" if above_floor else "<",
                    accuracy_floor),
                "Accuracy {:.4f} below consumer accuracy_floor {:.2f}. "
                "Lower floor or wait for improvement.".format(
                    accuracy, accuracy_floor)
                if not above_floor else None)

            # symbol_coverage_match
            if symbol_filter:
                missing = [s for s in symbol_filter
                           if s not in sym_coverage]
                covered = len(missing) == 0
                self._check(
                    "{}symbol_coverage_match".format(prefix), covered,
                    "[{}] Covers all filtered symbols: {}.".format(
                        pid, symbol_filter)
                    if covered else
                    "[{}] Missing symbols: {}.".format(pid, missing),
                    "Producer does not cover: {}. Remove from "
                    "symbol_filter or find additional producer.".format(
                        missing)
                    if not covered else None)
            else:
                self._check(
                    "{}symbol_coverage_match".format(prefix), True,
                    "[{}] No symbol filter — all symbols accepted.".format(
                        pid))

            # days_active_minimum: PASS >=30, WARN 14-29, FAIL <14
            if days >= 30:
                self._check(
                    "{}days_active_minimum".format(prefix), True,
                    "[{}] Days active: {} (>=30).".format(pid, days))
            elif days >= 14:
                self._check(
                    "{}days_active_minimum".format(prefix), True,
                    "[{}] Days active: {} (14-29, limited but "
                    "acceptable).".format(pid, days))
            else:
                self._check(
                    "{}days_active_minimum".format(prefix), False,
                    "[{}] Days active: {} (<14).".format(pid, days),
                    "Producer only active {} days. Wait for at least "
                    "14 days of history for meaningful backtest.".format(
                        days))

            # karma_direction
            if karma_dir == "POSITIVE":
                self._check(
                    "{}karma_direction".format(prefix), True,
                    "[{}] Karma direction: POSITIVE.".format(pid))
            elif karma_dir == "NEUTRAL":
                self._check(
                    "{}karma_direction".format(prefix), True,
                    "[{}] Karma direction: NEUTRAL (no edge, "
                    "but not harmful).".format(pid))
            else:
                self._check(
                    "{}karma_direction".format(prefix), False,
                    "[{}] Karma direction: {} (negative indicates net "
                    "harm).".format(pid, karma_dir),
                    "Producer has negative karma. Signals are worse than "
                    "random. Do not consume without INVERT policy.")

            # per_symbol_accuracy
            if symbol_filter and per_symbol:
                all_have_data = True
                for sym in symbol_filter:
                    if sym not in per_symbol:
                        all_have_data = False
                self._check(
                    "{}per_symbol_accuracy".format(prefix),
                    all_have_data,
                    "[{}] Per-symbol accuracy data available for all "
                    "filtered symbols.".format(pid)
                    if all_have_data else
                    "[{}] Missing per-symbol accuracy for some "
                    "filtered symbols.".format(pid),
                    "Add per-symbol accuracy data for all symbols in "
                    "consumer's symbol_filter."
                    if not all_have_data else None)
            else:
                self._check(
                    "{}per_symbol_accuracy".format(prefix), True,
                    "[{}] Per-symbol check skipped (no filter or "
                    "no data).".format(pid))


# =========================================================================
# C03: Calibration Adequacy
# =========================================================================

class CalibrationAdequacy(Check):
    """Evaluates whether the producer's calibration is adequate for
    consumption."""

    check_id = "C03"
    check_name = "Calibration Adequacy"
    hard_gate = False

    def evaluate(self):
        for pid, manifest in self.producers:
            cal = _safe_get(manifest, "calibration", default={})
            prefix = "{}_".format(pid) if len(self.producers) > 1 else ""

            ece = _safe_get(cal, "ece")
            brier = _safe_get(cal, "brier_score")
            verdict = _safe_get(cal, "verdict", default="")
            quality = _safe_get(cal, "confidence_quality", default="")
            bins = _safe_get(cal, "populated_bins", default=0) or 0
            reliability = _safe_get(cal, "reliability")
            recal = _safe_get(cal, "recalibration_method", default="")
            trustworthy = _safe_get(cal, "trustworthy", default=False)

            # ece_threshold: PASS <=0.05, WARN <=0.10, FAIL >0.10
            if ece is not None:
                if ece <= 0.05:
                    self._check(
                        "{}ece_threshold".format(prefix), True,
                        "[{}] ECE = {:.6f} (<=0.05, excellent).".format(
                            pid, ece))
                elif ece <= 0.10:
                    self._check(
                        "{}ece_threshold".format(prefix), True,
                        "[{}] ECE = {:.6f} (<=0.10, acceptable).".format(
                            pid, ece))
                else:
                    self._check(
                        "{}ece_threshold".format(prefix), False,
                        "[{}] ECE = {:.6f} (>0.10, poor "
                        "calibration).".format(pid, ece),
                        "ECE above 0.10 — confidence values are poorly "
                        "calibrated. Recalibrate before consuming.")
            else:
                self._check(
                    "{}ece_threshold".format(prefix), False,
                    "[{}] ECE not available.".format(pid),
                    "Compute ECE on resolved signals.")

            # brier_score_threshold: PASS <=0.25, WARN <=0.30, FAIL >0.30
            if brier is not None:
                if brier <= 0.25:
                    self._check(
                        "{}brier_score_threshold".format(prefix), True,
                        "[{}] Brier = {:.4f} (<=0.25, good).".format(
                            pid, brier))
                elif brier <= 0.30:
                    self._check(
                        "{}brier_score_threshold".format(prefix), True,
                        "[{}] Brier = {:.4f} (<=0.30, "
                        "acceptable).".format(pid, brier))
                else:
                    self._check(
                        "{}brier_score_threshold".format(prefix), False,
                        "[{}] Brier = {:.4f} (>0.30, poor).".format(
                            pid, brier),
                        "Brier score above 0.30 indicates poor probability "
                        "calibration. Review confidence methodology.")
            else:
                self._check(
                    "{}brier_score_threshold".format(prefix), False,
                    "[{}] Brier score not available.".format(pid),
                    "Compute Brier score on resolved signals.")

            # calibration_verdict
            ok_verdicts = ("WELL_CALIBRATED", "UNDERCONFIDENT",
                           "UNDIFFERENTIATED")
            cv_ok = verdict in ok_verdicts
            self._check(
                "{}calibration_verdict".format(prefix), cv_ok,
                "[{}] Calibration verdict: {} ({}).".format(
                    pid, verdict,
                    "acceptable" if cv_ok else "caution"),
                "Calibration verdict '{}' — confidence values may be "
                "unreliable. Apply recalibration.".format(verdict)
                if not cv_ok else None)

            # confidence_quality: EXCELLENT/GOOD = PASS, FAIR = WARN
            # (pass), POOR = FAIL
            good_qualities = ("EXCELLENT", "GOOD")
            fair_qualities = ("FAIR",)
            if quality in good_qualities:
                self._check(
                    "{}confidence_quality".format(prefix), True,
                    "[{}] Confidence quality: {}.".format(pid, quality))
            elif quality in fair_qualities:
                self._check(
                    "{}confidence_quality".format(prefix), True,
                    "[{}] Confidence quality: FAIR (acceptable).".format(
                        pid))
            else:
                self._check(
                    "{}confidence_quality".format(prefix), False,
                    "[{}] Confidence quality: {} (poor).".format(
                        pid, quality or "UNKNOWN"),
                    "Confidence quality is poor. Signals lack meaningful "
                    "probability differentiation.")

            # populated_bins_minimum: PASS >=5, WARN >=3, FAIL <3
            if bins >= 5:
                self._check(
                    "{}populated_bins_minimum".format(prefix), True,
                    "[{}] Populated bins: {} (>=5, good "
                    "spread).".format(pid, bins))
            elif bins >= 3:
                self._check(
                    "{}populated_bins_minimum".format(prefix), True,
                    "[{}] Populated bins: {} (>=3, minimal "
                    "spread).".format(pid, bins))
            else:
                self._check(
                    "{}populated_bins_minimum".format(prefix), False,
                    "[{}] Populated bins: {} (<3, confidence "
                    "clustering).".format(pid, bins),
                    "Only {} bins populated out of 10. Confidence values "
                    "are clustered — limited calibration "
                    "information.".format(bins))

            # reliability_metric: PASS <=0.005, WARN <=0.01, FAIL >0.01
            if reliability is not None:
                if reliability <= 0.005:
                    self._check(
                        "{}reliability_metric".format(prefix), True,
                        "[{}] Reliability = {:.6f} (<=0.005, "
                        "excellent).".format(pid, reliability))
                elif reliability <= 0.01:
                    self._check(
                        "{}reliability_metric".format(prefix), True,
                        "[{}] Reliability = {:.6f} (<=0.01, "
                        "acceptable).".format(pid, reliability))
                else:
                    self._check(
                        "{}reliability_metric".format(prefix), False,
                        "[{}] Reliability = {:.6f} (>0.01, "
                        "poor).".format(pid, reliability),
                        "Reliability metric above 0.01 — calibration "
                        "curve deviates significantly from diagonal.")
            else:
                self._check(
                    "{}reliability_metric".format(prefix), False,
                    "[{}] Reliability metric not available.".format(pid),
                    "Compute reliability component of Brier decomposition.")

            # recalibration_available
            has_recal = bool(recal) and recal.lower() != "none"
            self._check(
                "{}recalibration_available".format(prefix), has_recal,
                "[{}] Recalibration method: {}.".format(pid, recal)
                if has_recal else
                "[{}] No recalibration method available.".format(pid),
                "Configure a recalibration method (platt, isotonic) to "
                "correct confidence drift." if not has_recal else None)

            # calibration_trustworthy
            self._check(
                "{}calibration_trustworthy".format(prefix),
                bool(trustworthy),
                "[{}] Calibration trustworthy: {}.".format(
                    pid, trustworthy),
                "Calibration flagged as untrustworthy. Treat confidence "
                "values with skepticism." if not trustworthy else None)


# =========================================================================
# C04: Monitoring Wiring
# =========================================================================

class MonitoringWiring(Check):
    """Evaluates whether the consumer's monitoring config is adequate."""

    check_id = "C04"
    check_name = "Monitoring Wiring"
    hard_gate = False

    def evaluate(self):
        mon = _safe_get(self.config, "monitoring_preferences",
                        default={}) or {}
        risk_tol = _safe_get(self.config, "risk_tolerance",
                             default="MODERATE")

        channels = _safe_get(mon, "alert_channels", default=[]) or []
        drift_interval = _safe_get(mon, "drift_check_interval_hours",
                                   default=0) or 0
        freshness_max = _safe_get(mon, "freshness_max_hours",
                                  default=0) or 0
        accuracy_floor = _safe_get(mon, "accuracy_floor", default=0) or 0
        escalation = _safe_get(mon, "escalation_policy", default="")
        conf_floor = _safe_get(self.config, "confidence_floor",
                               default=None)

        # alert_channels_configured
        has_channels = isinstance(channels, list) and len(channels) > 0
        self._check(
            "alert_channels_configured", has_channels,
            "Alert channels: {}.".format(channels)
            if has_channels else
            "No alert channels configured.",
            "No alert channels configured. Add at least one: 'webhook', "
            "'email', 'slack'. Without alerts, degradation will go "
            "unnoticed." if not has_channels else None)

        # drift_check_interval_reasonable: PASS <=12h, WARN <=48h,
        # FAIL >48h or 0
        if 0 < drift_interval <= 12:
            self._check(
                "drift_check_interval_reasonable", True,
                "Drift check interval: {}h (<=12h, good).".format(
                    drift_interval))
        elif 0 < drift_interval <= 48:
            self._check(
                "drift_check_interval_reasonable", True,
                "Drift check interval: {}h (<=48h, acceptable).".format(
                    drift_interval))
        else:
            self._check(
                "drift_check_interval_reasonable", False,
                "Drift check interval: {}h (>48h or not set).".format(
                    drift_interval),
                "Set drift_check_interval_hours to <=48. Recommended: "
                "6h for CONSERVATIVE, 12h for MODERATE, 24h for "
                "AGGRESSIVE.")

        # freshness_threshold_set
        fresh_ok = 0 < freshness_max <= 168
        self._check(
            "freshness_threshold_set", fresh_ok,
            "Freshness max: {}h ({}).".format(
                freshness_max,
                "within 7d limit" if fresh_ok else "out of range"),
            "Set freshness_max_hours to a value between 1 and 168 (7 "
            "days). Current: {}.".format(freshness_max)
            if not fresh_ok else None)

        # accuracy_floor_reasonable
        floor_ok = 0.40 <= accuracy_floor <= 0.60
        self._check(
            "accuracy_floor_reasonable", floor_ok,
            "Accuracy floor: {:.2f} ({}).".format(
                accuracy_floor,
                "reasonable" if floor_ok else "out of range [0.40, 0.60]"),
            "Set accuracy_floor between 0.40 and 0.60. Values outside "
            "this range are either too permissive or too strict."
            if not floor_ok else None)

        # escalation_policy_valid
        esc_valid = escalation in VALID_ESCALATION_POLICIES
        self._check(
            "escalation_policy_valid", esc_valid,
            "Escalation policy: {} ({}).".format(
                escalation,
                "valid" if esc_valid else "INVALID"),
            "Set escalation_policy to one of: {}. Got: '{}'.".format(
                ", ".join(VALID_ESCALATION_POLICIES), escalation)
            if not esc_valid else None)

        # escalation_matches_risk
        if risk_tol == "CONSERVATIVE":
            esc_match = escalation == "AUTO_PAUSE_ON_DEGRADED"
        elif risk_tol == "MODERATE":
            esc_match = escalation in (
                "AUTO_PAUSE_ON_DEGRADED", "MANUAL_REVIEW")
        else:
            esc_match = True  # AGGRESSIVE can use anything
        self._check(
            "escalation_matches_risk", esc_match,
            "Escalation '{}' aligns with {} risk tolerance.".format(
                escalation, risk_tol)
            if esc_match else
            "Escalation '{}' too lenient for {} risk tolerance.".format(
                escalation, risk_tol),
            "{} risk tolerance should use AUTO_PAUSE_ON_DEGRADED, not "
            "'{}'.".format(risk_tol, escalation)
            if not esc_match else None)

        # monitoring_thresholds_complete
        fields_present = all([
            drift_interval > 0,
            freshness_max > 0,
            accuracy_floor > 0,
            bool(escalation),
        ])
        self._check(
            "monitoring_thresholds_complete", fields_present,
            "All 4 monitoring fields present and valid."
            if fields_present else
            "Missing or zero monitoring fields.",
            "Ensure drift_check_interval_hours, freshness_max_hours, "
            "accuracy_floor, and escalation_policy are all set to "
            "valid non-zero values." if not fields_present else None)

        # confidence_floor_set
        cf_ok = (conf_floor is not None and
                 isinstance(conf_floor, (int, float)) and
                 0.0 <= conf_floor <= 1.0)
        self._check(
            "confidence_floor_set", cf_ok,
            "Confidence floor: {}.".format(conf_floor)
            if cf_ok else
            "Confidence floor invalid: {}.".format(conf_floor),
            "Set confidence_floor to a value in [0.0, 1.0]."
            if not cf_ok else None)


# =========================================================================
# C05: Configuration Consistency
# =========================================================================

class ConfigConsistency(Check):
    """Validates internal consistency of the consumer config."""

    check_id = "C05"
    check_name = "Configuration Consistency"
    hard_gate = False

    def evaluate(self):
        cfg = self.config
        risk_tol = _safe_get(cfg, "risk_tolerance", default="")
        mon = _safe_get(cfg, "monitoring_preferences", default={}) or {}

        # consumer_id_present
        cid = _safe_get(cfg, "consumer_id", default="")
        self._check(
            "consumer_id_present", bool(cid),
            "Consumer ID: '{}'.".format(cid) if cid else
            "Consumer ID is empty.",
            "Set 'consumer_id' to a non-empty string."
            if not cid else None)

        # integration_mode_valid
        mode = _safe_get(cfg, "integration_mode", default="")
        mode_ok = mode in VALID_INTEGRATION_MODES
        self._check(
            "integration_mode_valid", mode_ok,
            "Integration mode: {} ({}).".format(
                mode, "valid" if mode_ok else "INVALID"),
            "Set integration_mode to one of: {}. Got: '{}'.".format(
                ", ".join(VALID_INTEGRATION_MODES), mode)
            if not mode_ok else None)

        # risk_tolerance_valid
        risk_ok = risk_tol in VALID_RISK_TOLERANCES
        self._check(
            "risk_tolerance_valid", risk_ok,
            "Risk tolerance: {} ({}).".format(
                risk_tol, "valid" if risk_ok else "INVALID"),
            "Set risk_tolerance to one of: {}. Got: '{}'.".format(
                ", ".join(VALID_RISK_TOLERANCES), risk_tol)
            if not risk_ok else None)

        # confidence_floor_bounded
        cf = _safe_get(cfg, "confidence_floor", default=None)
        cf_ok = (cf is not None and isinstance(cf, (int, float)) and
                 0.0 <= cf <= 1.0)
        self._check(
            "confidence_floor_bounded", cf_ok,
            "Confidence floor: {} (in [0.0, 1.0]).".format(cf)
            if cf_ok else
            "Confidence floor: {} (out of bounds).".format(cf),
            "Set confidence_floor to a value in [0.0, 1.0]. Got: "
            "{}.".format(cf) if not cf_ok else None)

        # max_position_bounded
        mp = _safe_get(cfg, "max_position_pct", default=None)
        mp_ok = (mp is not None and isinstance(mp, (int, float)) and
                 0.0 < mp <= 1.0)
        self._check(
            "max_position_bounded", mp_ok,
            "Max position: {} (in (0.0, 1.0]).".format(mp)
            if mp_ok else
            "Max position: {} (out of bounds).".format(mp),
            "Set max_position_pct to a value in (0.0, 1.0]. Got: "
            "{}.".format(mp) if not mp_ok else None)

        # symbol_filter_populated
        sf = _safe_get(cfg, "symbol_filter", default=[]) or []
        sf_ok = isinstance(sf, list) and len(sf) > 0
        self._check(
            "symbol_filter_populated", sf_ok,
            "Symbol filter: {} ({} symbols).".format(sf, len(sf))
            if sf_ok else
            "Symbol filter is empty.",
            "Add at least 1 symbol to symbol_filter (e.g., ['BTC', "
            "'ETH'])." if not sf_ok else None)

        # protocol_version_semver
        pv = _safe_get(cfg, "protocol_version", default="")
        pv_ok = _is_semver(pv)
        self._check(
            "protocol_version_semver", pv_ok,
            "Protocol version: {} ({}).".format(
                pv, "valid semver" if pv_ok else "INVALID"),
            "Set protocol_version to valid semver (e.g., '1.0.0'). Got: "
            "'{}'.".format(pv) if not pv_ok else None)

        # target_producers_non_empty
        tp = _safe_get(cfg, "target_producers", default=[]) or []
        tp_ok = isinstance(tp, list) and len(tp) > 0
        self._check(
            "target_producers_non_empty", tp_ok,
            "Target producers: {} ({}).".format(tp, len(tp))
            if tp_ok else
            "No target producers specified.",
            "Add at least 1 producer to target_producers."
            if not tp_ok else None)

        # risk_monitoring_alignment
        drift_hrs = _safe_get(mon, "drift_check_interval_hours",
                              default=0) or 0
        esc = _safe_get(mon, "escalation_policy", default="")
        if risk_tol == "CONSERVATIVE":
            aligned = (drift_hrs > 0 and drift_hrs <= 12 and
                       esc == "AUTO_PAUSE_ON_DEGRADED")
            self._check(
                "risk_monitoring_alignment", aligned,
                "CONSERVATIVE monitoring: drift {}h, escalation "
                "'{}' ({}).".format(
                    drift_hrs, esc,
                    "aligned" if aligned else "misaligned"),
                "CONSERVATIVE risk requires drift_check <=12h and "
                "AUTO_PAUSE_ON_DEGRADED. Currently: drift={}h, "
                "escalation='{}'.".format(drift_hrs, esc)
                if not aligned else None)
        elif risk_tol == "MODERATE":
            aligned = 0 < drift_hrs <= 24
            self._check(
                "risk_monitoring_alignment", aligned,
                "MODERATE monitoring: drift {}h ({}).".format(
                    drift_hrs, "aligned" if aligned else "too slow"),
                "MODERATE risk should have drift_check <=24h. "
                "Currently: {}h.".format(drift_hrs)
                if not aligned else None)
        else:
            self._check(
                "risk_monitoring_alignment", True,
                "Risk-monitoring alignment check skipped for "
                "'{}' tolerance.".format(risk_tol))

        # position_risk_alignment
        if risk_tol == "CONSERVATIVE":
            pos_ok = mp is not None and mp <= 0.05
            self._check(
                "position_risk_alignment", pos_ok,
                "CONSERVATIVE max_position: {} ({}).".format(
                    mp, "<=0.05" if pos_ok else ">0.05"),
                "CONSERVATIVE risk tolerance should have "
                "max_position_pct <=0.05. Got: {}.".format(mp)
                if not pos_ok else None)
        elif risk_tol == "MODERATE":
            pos_ok = mp is not None and mp <= 0.15
            self._check(
                "position_risk_alignment", pos_ok,
                "MODERATE max_position: {} ({}).".format(
                    mp, "<=0.15" if pos_ok else ">0.15"),
                "MODERATE risk tolerance should have "
                "max_position_pct <=0.15. Got: {}.".format(mp)
                if not pos_ok else None)
        else:
            self._check(
                "position_risk_alignment", True,
                "Position-risk alignment check skipped for "
                "'{}' tolerance.".format(risk_tol))


# =========================================================================
# C06: Volume Sufficiency
# =========================================================================

class VolumeSufficiency(Check):
    """Cross-checks producer volume against consumer needs."""

    check_id = "C06"
    check_name = "Volume Sufficiency"
    hard_gate = False

    def evaluate(self):
        mode = _safe_get(self.config, "integration_mode",
                         default="MANUAL")
        symbol_filter = _safe_get(self.config, "symbol_filter",
                                  default=[]) or []

        for pid, manifest in self.producers:
            res = _safe_get(manifest, "resolution", default={})
            total = _safe_get(res, "total_signals", default=0) or 0
            resolution_rate = _safe_get(res, "resolution_rate",
                                        default=0) or 0
            per_symbol = _safe_get(res, "per_symbol", default={}) or {}
            cadence = _safe_get(manifest, "metadata",
                                "signal_cadence_hours", default=0) or 0

            prefix = "{}_".format(pid) if len(self.producers) > 1 else ""

            # total_signals_minimum: PASS >=500, WARN >=100, FAIL <100
            if total >= 500:
                self._check(
                    "{}total_signals_minimum".format(prefix), True,
                    "[{}] Total signals: {} (>=500).".format(pid, total))
            elif total >= 100:
                self._check(
                    "{}total_signals_minimum".format(prefix), True,
                    "[{}] Total signals: {} (100-499, "
                    "adequate).".format(pid, total))
            else:
                self._check(
                    "{}total_signals_minimum".format(prefix), False,
                    "[{}] Total signals: {} (<100).".format(pid, total),
                    "Producer has only {} signals. Need at least 100 for "
                    "meaningful consumption.".format(total))

            # signals_per_symbol_minimum: >=100 PASS, 30-99 WARN, <30 FAIL
            if symbol_filter:
                all_ok = True
                sym_issues = []
                for sym in symbol_filter:
                    sym_data = per_symbol.get(sym, {})
                    n = _safe_get(sym_data, "n", default=0) or 0
                    if n >= 100:
                        pass  # fine
                    elif n >= 30:
                        pass  # WARN level, still counts as pass
                    else:
                        all_ok = False
                        sym_issues.append("{}: {} signals".format(sym, n))
                self._check(
                    "{}signals_per_symbol_minimum".format(prefix),
                    all_ok,
                    "[{}] Per-symbol volume adequate for all "
                    "filtered symbols.".format(pid) if all_ok else
                    "[{}] Insufficient per-symbol volume: {}.".format(
                        pid, "; ".join(sym_issues)),
                    "Some symbols have <30 signals. Need at least 30 per "
                    "symbol for meaningful per-symbol analysis."
                    if not all_ok else None)
            else:
                self._check(
                    "{}signals_per_symbol_minimum".format(prefix), True,
                    "[{}] No symbol filter — per-symbol check "
                    "skipped.".format(pid))

            # signal_cadence_adequate
            if mode == "AUTOMATED":
                cadence_ok = 0 < cadence <= 4
            elif mode == "SEMI_AUTOMATED":
                cadence_ok = 0 < cadence <= 24
            else:
                cadence_ok = cadence > 0
            self._check(
                "{}signal_cadence_adequate".format(prefix), cadence_ok,
                "[{}] Signal cadence: {}h ({} for {} "
                "mode).".format(
                    pid, cadence,
                    "adequate" if cadence_ok else "too slow",
                    mode),
                "Signal cadence {}h too slow for {} mode. Need <={}h.".format(
                    cadence, mode,
                    4 if mode == "AUTOMATED" else 24)
                if not cadence_ok else None)

            # resolution_rate_adequate
            rr_ok = resolution_rate >= 0.70
            self._check(
                "{}resolution_rate_adequate".format(prefix), rr_ok,
                "[{}] Resolution rate: {:.1%} ({}).".format(
                    pid, resolution_rate,
                    ">=70%" if rr_ok else "<70%"),
                "Resolution rate {:.1%} below 70% threshold. Too many "
                "signals go unresolved.".format(resolution_rate)
                if not rr_ok else None)


# =========================================================================
# C07: Proof Freshness
# =========================================================================

class ProofFreshness(Check):
    """Validates proof surface recency and integrity."""

    check_id = "C07"
    check_name = "Proof Freshness"
    hard_gate = False

    def evaluate(self):
        now = datetime.now(timezone.utc)

        for pid, manifest in self.producers:
            trust = _safe_get(manifest, "trust", default={})
            meta = _safe_get(manifest, "metadata", default={})
            prefix = "{}_".format(pid) if len(self.producers) > 1 else ""

            # proof_surface_available
            has_trust = bool(trust) or bool(meta)
            self._check(
                "{}proof_surface_available".format(prefix), has_trust,
                "[{}] Trust data or metadata present.".format(pid)
                if has_trust else
                "[{}] No trust data or metadata.".format(pid),
                "Provide producer manifest with trust and metadata "
                "sections." if not has_trust else None)

            # days_since_last_signal: PASS <=3, WARN <=7, FAIL >7
            last_signal = _safe_get(meta, "last_signal")
            if last_signal:
                last_dt = _parse_iso(last_signal)
                if last_dt:
                    delta = (now - last_dt).total_seconds() / 86400.0
                    if delta <= 3:
                        self._check(
                            "{}days_since_last_signal".format(prefix),
                            True,
                            "[{}] Last signal {:.1f} days ago "
                            "(<=3d, fresh).".format(pid, delta))
                    elif delta <= 7:
                        self._check(
                            "{}days_since_last_signal".format(prefix),
                            True,
                            "[{}] Last signal {:.1f} days ago "
                            "(<=7d, acceptable).".format(pid, delta))
                    else:
                        self._check(
                            "{}days_since_last_signal".format(prefix),
                            False,
                            "[{}] Last signal {:.1f} days ago "
                            "(>7d, stale).".format(pid, delta),
                            "Last signal more than 7 days old. Producer "
                            "may be inactive.")
                else:
                    self._check(
                        "{}days_since_last_signal".format(prefix), False,
                        "[{}] Cannot parse last_signal "
                        "timestamp.".format(pid),
                        "Fix last_signal format to ISO 8601.")
            else:
                self._check(
                    "{}days_since_last_signal".format(prefix), False,
                    "[{}] No last_signal timestamp.".format(pid),
                    "Add last_signal to producer metadata.")

            # drift_status_acceptable
            drift = _safe_get(trust, "drift_status")
            # Some manifests may not have explicit drift_status;
            # infer from trust data
            if drift is not None:
                if drift in ("STABLE", "WATCH"):
                    self._check(
                        "{}drift_status_acceptable".format(prefix),
                        True,
                        "[{}] Drift status: {} (healthy).".format(
                            pid, drift))
                elif drift == "DRIFTING":
                    self._check(
                        "{}drift_status_acceptable".format(prefix),
                        True,
                        "[{}] Drift status: DRIFTING "
                        "(monitor closely).".format(pid))
                else:
                    self._check(
                        "{}drift_status_acceptable".format(prefix),
                        False,
                        "[{}] Drift status: {} (degraded).".format(
                            pid, drift),
                        "Producer drift is DEGRADED. Wait for "
                        "stabilization.")
            else:
                # Infer from trust score level
                ts = _safe_get(trust, "composite_trust_score",
                               default=0) or 0
                inferred_ok = ts >= 0.30
                self._check(
                    "{}drift_status_acceptable".format(prefix),
                    inferred_ok,
                    "[{}] No explicit drift_status. Inferred from trust "
                    "score {:.3f}: {}.".format(
                        pid, ts,
                        "acceptable" if inferred_ok else "concerning"),
                    "Add drift_status to producer manifest or improve "
                    "trust score." if not inferred_ok else None)

            # proof_hash_present
            proof_hash = _safe_get(manifest, "proof_surface_hash")
            self._check(
                "{}proof_hash_present".format(prefix),
                bool(proof_hash),
                "[{}] Proof surface hash: {}.".format(pid, proof_hash)
                if proof_hash else
                "[{}] No proof_surface_hash field.".format(pid),
                "Add proof_surface_hash for tamper detection."
                if not proof_hash else None)

            # metadata_complete
            has_first = _safe_get(meta, "first_signal") is not None
            has_last = _safe_get(meta, "last_signal") is not None
            has_days = _safe_get(meta, "days_active") is not None
            meta_ok = has_first and has_last and has_days
            self._check(
                "{}metadata_complete".format(prefix), meta_ok,
                "[{}] Metadata complete: first_signal={}, last_signal={},"
                " days_active={}.".format(
                    pid,
                    "YES" if has_first else "NO",
                    "YES" if has_last else "NO",
                    "YES" if has_days else "NO"),
                "Add missing metadata fields: {}.".format(
                    ", ".join(f for f, v in [
                        ("first_signal", has_first),
                        ("last_signal", has_last),
                        ("days_active", has_days),
                    ] if not v))
                if not meta_ok else None)


# =========================================================================
# Monitoring Threshold Recommender
# =========================================================================

class MonitoringThresholdRecommender:
    """Generates recommended monitoring thresholds based on producer
    metrics and consumer risk tolerance."""

    def recommend(self, config, producers):
        risk_tol = _safe_get(config, "risk_tolerance",
                             default="MODERATE")
        conf_floor_cfg = _safe_get(config, "confidence_floor",
                                   default=0.50)
        if not isinstance(conf_floor_cfg, (int, float)):
            conf_floor_cfg = 0.50

        # Collect metrics across producers
        accuracies = []
        ci_widths = []
        brier_scores = []
        ece_values = []
        karma_nets = []

        for pid, manifest in producers:
            acc = _safe_get(manifest, "resolution", "accuracy", "overall")
            lo = _safe_get(manifest, "resolution", "accuracy", "lower_ci")
            hi = _safe_get(manifest, "resolution", "accuracy", "upper_ci")
            brier = _safe_get(manifest, "calibration", "brier_score")
            ece = _safe_get(manifest, "calibration", "ece")
            karma = _safe_get(manifest, "resolution", "karma", "net")

            if acc is not None:
                accuracies.append(acc)
            if lo is not None and hi is not None:
                ci_widths.append(hi - lo)
            if brier is not None:
                brier_scores.append(brier)
            if ece is not None:
                ece_values.append(ece)
            if karma is not None:
                karma_nets.append(karma)

        # Risk-based multipliers
        risk_config = {
            "CONSERVATIVE": {
                "ci_mult": 2.0,
                "drift_hours": 6,
                "freshness_hours": 12,
                "position_cap": 0.05,
                "review_days": 7,
            },
            "MODERATE": {
                "ci_mult": 1.5,
                "drift_hours": 12,
                "freshness_hours": 24,
                "position_cap": 0.15,
                "review_days": 14,
            },
            "AGGRESSIVE": {
                "ci_mult": 1.0,
                "drift_hours": 24,
                "freshness_hours": 48,
                "position_cap": 0.30,
                "review_days": 30,
            },
        }
        rc = risk_config.get(risk_tol, risk_config["MODERATE"])

        # Compute recommendations
        if accuracies and ci_widths:
            min_acc = min(accuracies)
            max_ci = max(ci_widths)
            acc_alert = round(
                min_acc - rc["ci_mult"] * max_ci, 4)
            acc_alert = max(0.30, min(acc_alert, 0.60))
        else:
            acc_alert = 0.48

        if brier_scores:
            max_brier = max(brier_scores)
            brier_alert = round(max_brier + 0.02, 4)
            brier_alert = min(brier_alert, 0.35)
        else:
            brier_alert = 0.28

        # Position sizing from karma (simplified Kelly)
        if karma_nets and accuracies:
            avg_acc = sum(accuracies) / len(accuracies)
            edge = avg_acc - 0.50
            if edge > 0:
                kelly = round(edge / 1.0, 4)  # simplified: edge / odds
                position_limit = round(
                    min(kelly, rc["position_cap"]), 4)
            else:
                position_limit = round(rc["position_cap"] * 0.5, 4)
        else:
            position_limit = round(rc["position_cap"] * 0.5, 4)

        # Confidence floor: higher of configured and data-driven
        if accuracies and ece_values:
            data_floor = round(1.0 - max(ece_values) * 5, 2)
            data_floor = max(0.30, min(data_floor, 0.70))
        else:
            data_floor = 0.50
        conf_floor = round(max(conf_floor_cfg, data_floor), 2)

        # Escalation triggers
        triggers = [
            "trust_score_below_{:.2f}".format(
                0.50 if risk_tol == "CONSERVATIVE" else 0.40),
            "drift_DEGRADED",
            "accuracy_below_floor",
        ]
        if brier_scores and max(brier_scores) > 0.25:
            triggers.append("brier_above_{:.2f}".format(brier_alert))

        recommended = {
            "accuracy_alert_threshold": acc_alert,
            "brier_alert_threshold": brier_alert,
            "drift_check_hours": rc["drift_hours"],
            "freshness_max_hours": rc["freshness_hours"],
            "position_size_limit": position_limit,
            "confidence_floor": conf_floor,
            "escalation_triggers": triggers,
            "review_cadence_days": rc["review_days"],
        }

        # Echo back what consumer configured
        mon = _safe_get(config, "monitoring_preferences",
                        default={}) or {}
        configured = {
            "accuracy_floor": _safe_get(mon, "accuracy_floor"),
            "drift_check_interval_hours": _safe_get(
                mon, "drift_check_interval_hours"),
            "freshness_max_hours": _safe_get(mon, "freshness_max_hours"),
            "escalation_policy": _safe_get(mon, "escalation_policy"),
            "alert_channels": _safe_get(mon, "alert_channels"),
            "confidence_floor": conf_floor_cfg,
            "max_position_pct": _safe_get(config, "max_position_pct"),
        }

        # Identify gaps
        gaps = []
        # Drift check
        cfg_drift = _safe_get(mon, "drift_check_interval_hours",
                              default=0) or 0
        if cfg_drift > rc["drift_hours"]:
            severity = ("HIGH" if cfg_drift > rc["drift_hours"] * 4
                        else "MEDIUM")
            gaps.append({
                "field": "drift_check_interval_hours",
                "configured": cfg_drift,
                "recommended": rc["drift_hours"],
                "severity": severity,
                "remediation": "Reduce drift check interval from {}h to "
                               "{}h for {} risk tolerance.".format(
                                   cfg_drift, rc["drift_hours"], risk_tol),
            })

        # Freshness
        cfg_fresh = _safe_get(mon, "freshness_max_hours",
                              default=0) or 0
        if cfg_fresh > rc["freshness_hours"]:
            severity = ("HIGH" if cfg_fresh > rc["freshness_hours"] * 4
                        else "MEDIUM")
            gaps.append({
                "field": "freshness_max_hours",
                "configured": cfg_fresh,
                "recommended": rc["freshness_hours"],
                "severity": severity,
                "remediation": "Reduce freshness threshold from {}h to "
                               "{}h for {} risk tolerance.".format(
                                   cfg_fresh, rc["freshness_hours"],
                                   risk_tol),
            })

        # Accuracy floor
        cfg_acc_floor = _safe_get(mon, "accuracy_floor",
                                  default=0) or 0
        if cfg_acc_floor > 0 and acc_alert > cfg_acc_floor + 0.02:
            gaps.append({
                "field": "accuracy_floor",
                "configured": cfg_acc_floor,
                "recommended": acc_alert,
                "severity": "LOW",
                "remediation": "Consider raising accuracy_floor from "
                               "{} to {} based on producer CI.".format(
                                   cfg_acc_floor, acc_alert),
            })

        # Position size
        cfg_pos = _safe_get(config, "max_position_pct",
                            default=0) or 0
        if cfg_pos > position_limit + 0.01:
            gaps.append({
                "field": "max_position_pct",
                "configured": cfg_pos,
                "recommended": position_limit,
                "severity": "MEDIUM",
                "remediation": "Reduce max_position_pct from {} to {} "
                               "based on producer edge and {} risk "
                               "tolerance.".format(
                                   cfg_pos, position_limit, risk_tol),
            })

        # Confidence floor
        if conf_floor_cfg < conf_floor - 0.01:
            gaps.append({
                "field": "confidence_floor",
                "configured": conf_floor_cfg,
                "recommended": conf_floor,
                "severity": "LOW",
                "remediation": "Raise confidence_floor from {} to {} "
                               "based on producer calibration data.".format(
                                   conf_floor_cfg, conf_floor),
            })

        return {
            "recommended": recommended,
            "configured": configured,
            "gaps": gaps,
        }


# =========================================================================
# Readiness Summary Builder
# =========================================================================

class ReadinessSummaryBuilder:
    """Computes overall readiness verdict from check results."""

    def build(self, check_results):
        passed = sum(1 for c in check_results if c["verdict"] == "PASS")
        warned = sum(1 for c in check_results if c["verdict"] == "WARN")
        failed = sum(1 for c in check_results if c["verdict"] == "FAIL")

        # Check hard gate failures
        hard_gate_triggered = any(
            c["verdict"] == "FAIL" and c["hard_gate"]
            for c in check_results
        )

        # Weighted composite score
        weighted_sum = sum(
            VERDICT_SCORES[c["verdict"]] * c["weight"]
            for c in check_results
        )
        total_weight = sum(c["weight"] for c in check_results)
        overall_score = (weighted_sum / total_weight
                         if total_weight > 0 else 0.0)

        # Determine verdict
        if hard_gate_triggered:
            overall_verdict = "NOT_READY"
        elif overall_score >= 0.75:
            overall_verdict = "READY"
        elif overall_score >= 0.50:
            overall_verdict = "READY_WITH_WARNINGS"
        else:
            overall_verdict = "NOT_READY"

        grade = _score_to_grade(overall_score)

        # Build blockers and warnings
        blockers = []
        warnings = []
        for c in check_results:
            if c["verdict"] == "FAIL":
                failed_checks = [
                    ch for ch in c["checks"] if not ch["passed"]]
                remediation = "; ".join(
                    ch["remediation"] for ch in failed_checks
                    if ch.get("remediation")
                )[:500] or "Fix failing checks in {}".format(c["check_id"])
                blockers.append({
                    "check_id": c["check_id"],
                    "description": c["summary"],
                    "remediation": remediation,
                })
            elif c["verdict"] == "WARN":
                warn_checks = [
                    ch for ch in c["checks"] if not ch["passed"]]
                remediation = "; ".join(
                    ch["remediation"] for ch in warn_checks
                    if ch.get("remediation")
                )[:500] or "Address warnings in {}".format(c["check_id"])
                warnings.append({
                    "check_id": c["check_id"],
                    "description": c["summary"],
                    "remediation": remediation,
                })

        return {
            "overall_verdict": overall_verdict,
            "overall_score": round(overall_score, 4),
            "grade": grade,
            "checks_passed": passed,
            "checks_warned": warned,
            "checks_failed": failed,
            "hard_gate_triggered": hard_gate_triggered,
            "blockers": blockers,
            "warnings": warnings,
        }


# =========================================================================
# Hash Chain Builder
# =========================================================================

class HashChainBuilder:
    """Builds SHA-256 hash chain for report integrity."""

    def build(self, report_body, source_artifacts, previous_hash=None):
        """Zero-then-fill pattern."""
        artifact_hashes = [
            {"name": a["name"], "hash": a["content_hash"]}
            for a in source_artifacts
        ]

        # Compute report content hash (excluding meta hashes)
        content_for_hash = json.dumps(
            report_body, sort_keys=True, separators=(",", ":"))
        content_hash = _sha256_str(content_for_hash)

        # Report hash includes content + artifact hashes
        chain_input = content_hash + "".join(
            a["hash"] for a in artifact_hashes)
        if previous_hash:
            chain_input += previous_hash
        report_hash = _sha256_str(chain_input)

        chain_length = 1
        if previous_hash:
            chain_length += 1

        return {
            "algorithm": "SHA-256",
            "report_hash": report_hash,
            "previous_report_hash": previous_hash,
            "chain_length": chain_length,
            "artifact_hashes": artifact_hashes,
        }, content_hash


# =========================================================================
# Limitation Generator
# =========================================================================

class LimitationGenerator:
    """Generates standard limitation disclosures."""

    LIMITATIONS = [
        {
            "id": "L01_OFFLINE_ONLY",
            "description": (
                "No live connectivity tested. Producer endpoint "
                "availability, latency, and rate limits not verified."),
            "bias_direction": "OVERSTATED_READINESS",
            "bias_magnitude": "MODERATE",
        },
        {
            "id": "L02_POINT_IN_TIME",
            "description": (
                "Snapshot evaluation. Producer metrics may improve or "
                "degrade after this report."),
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "MODERATE",
        },
        {
            "id": "L03_SINGLE_PRODUCER_FOCUS",
            "description": (
                "Evaluates each producer independently. Cross-producer "
                "correlation and concentration risk not assessed."),
            "bias_direction": "UNDERSTATED_RISK",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L04_THRESHOLD_SENSITIVITY",
            "description": (
                "PASS/WARN/FAIL thresholds are derived from network "
                "conventions, not calibrated per-consumer."),
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L05_MONITORING_CONFIG_ONLY",
            "description": (
                "Validates monitoring configuration, not that monitoring "
                "infrastructure is operational."),
            "bias_direction": "OVERSTATED_READINESS",
            "bias_magnitude": "MODERATE",
        },
        {
            "id": "L06_BACKTEST_NOT_FORWARD",
            "description": (
                "Backtest viability uses historical metrics. Forward "
                "performance may differ significantly."),
            "bias_direction": "OVERSTATED_READINESS",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L07_RISK_TOLERANCE_MAPPING",
            "description": (
                "Risk tolerance to threshold mapping uses conservative "
                "defaults. Consumers may have domain-specific "
                "requirements."),
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L08_CALIBRATION_LAG",
            "description": (
                "Calibration metrics reflect historical windows. Recent "
                "calibration drift may not be captured."),
            "bias_direction": "UNDERSTATED_RISK",
            "bias_magnitude": "LOW",
        },
    ]

    def generate(self):
        return self.LIMITATIONS[:]


# =========================================================================
# Per-Producer Summary Builder
# =========================================================================

class PerProducerSummaryBuilder:
    """Builds per-producer summary for the report."""

    def build(self, config, producers):
        symbol_filter = _safe_get(config, "symbol_filter",
                                  default=[]) or []
        summaries = []

        for pid, manifest in producers:
            trust = _safe_get(manifest, "trust", default={})
            res = _safe_get(manifest, "resolution", default={})
            cal = _safe_get(manifest, "calibration", default={})
            sym_coverage = _safe_get(res, "symbol_coverage",
                                     default=[]) or []

            matched = [s for s in symbol_filter if s in sym_coverage]
            missing = [s for s in symbol_filter if s not in sym_coverage]

            # Determine integration safety
            tv = _safe_get(trust, "verdict", default="UNKNOWN")
            ts = _safe_get(trust, "composite_trust_score", default=0) or 0
            safe = tv != "AVOID" and ts >= 0.30

            # Collect caveats
            caveats = []
            tg = _safe_get(trust, "grade", default="")
            if tg and tg not in ("A", "B"):
                caveats.append("trust score {} grade".format(tg))
            dims = _safe_get(trust, "dimensions", default={}) or {}
            for dim_name, dim_data in dims.items():
                if isinstance(dim_data, dict):
                    dg = dim_data.get("grade", "")
                    if dg == "F":
                        caveats.append(
                            "{} dimension F".format(dim_name))
            cal_verdict = _safe_get(cal, "verdict", default="")
            if cal_verdict in ("OVERCONFIDENT", "UNDIFFERENTIATED"):
                caveats.append(
                    "calibration {}".format(cal_verdict.lower()))
            acc = _safe_get(res, "accuracy", "overall", default=0) or 0
            if acc > 0 and acc <= 0.52:
                caveats.append("marginal accuracy {:.4f}".format(acc))

            summaries.append({
                "producer_id": pid,
                "trust_verdict": tv,
                "trust_score": ts,
                "accuracy": acc,
                "brier_score": _safe_get(cal, "brier_score"),
                "symbols_matched": matched,
                "symbols_missing": missing,
                "integration_safe": safe,
                "caveats": caveats,
            })

        return summaries


# =========================================================================
# Readiness Report Builder (Orchestrator)
# =========================================================================

class ReadinessReportBuilder:
    """Orchestrates all checks and assembles the final report."""

    def __init__(self, previous_report_path=None):
        self.previous_report_path = previous_report_path
        self.loader = ConfigLoader()
        self.hash_builder = HashChainBuilder()

    def build(self, config_dir=None, config_path=None,
              producer_paths=None):
        # 1. Load config + producer manifests
        if config_dir:
            self.loader.load_from_directory(config_dir)
        elif config_path:
            self.loader.load_config(config_path)
            if producer_paths:
                for pp in producer_paths:
                    self.loader.load_producer(pp)
        else:
            raise ValueError(
                "Provide config_dir or config_path")

        config = self.loader.config
        producers = self.loader.producer_manifests
        source_artifacts = self.loader.get_source_artifacts()

        # Load previous hash if provided
        previous_hash = None
        if self.previous_report_path:
            prev = _load_json(self.previous_report_path)
            if prev:
                previous_hash = _safe_get(
                    prev, "hash_chain", "report_hash")

        # 2. Run C01 through C07 (all run regardless of hard gate)
        checks = [
            TrustPreCheck(config, producers),
            BacktestViability(config, producers),
            CalibrationAdequacy(config, producers),
            MonitoringWiring(config, producers),
            ConfigConsistency(config, producers),
            VolumeSufficiency(config, producers),
            ProofFreshness(config, producers),
        ]
        check_results = [c.run() for c in checks]

        # 3. Build monitoring threshold recommendations
        recommender = MonitoringThresholdRecommender()
        monitoring = recommender.recommend(config, producers)

        # 4. Build readiness summary
        summary_builder = ReadinessSummaryBuilder()
        readiness = summary_builder.build(check_results)

        # 5. Build per-producer summary
        pps_builder = PerProducerSummaryBuilder()
        per_producer = pps_builder.build(config, producers)

        # 6. Build limitations
        lim_gen = LimitationGenerator()
        limitations = lim_gen.generate()

        # 7. Build consumer config summary
        config_summary = {
            "consumer_id": _safe_get(config, "consumer_id",
                                     default=""),
            "integration_mode": _safe_get(config, "integration_mode",
                                          default=""),
            "risk_tolerance": _safe_get(config, "risk_tolerance",
                                        default=""),
            "target_producers": _safe_get(config, "target_producers",
                                          default=[]),
            "symbol_filter": _safe_get(config, "symbol_filter",
                                       default=[]),
            "confidence_floor": _safe_get(config, "confidence_floor",
                                          default=None),
            "max_position_pct": _safe_get(config, "max_position_pct",
                                          default=None),
        }

        # 8. Assemble report body (with zero placeholders)
        report = {
            "schema_version": SCHEMA_VERSION,
            "meta": {
                "report_id": "CRC-000000000000",
                "generated_at": _now_iso(),
                "generator_version": GENERATOR_VERSION,
                "content_hash": "0" * 64,
                "consumer_id": config_summary["consumer_id"],
                "offline_mode": True,
            },
            "source_artifacts": source_artifacts,
            "consumer_config_summary": config_summary,
            "checks": check_results,
            "readiness_summary": readiness,
            "monitoring_thresholds": monitoring,
            "per_producer_summary": per_producer,
            "hash_chain": {
                "algorithm": "SHA-256",
                "report_hash": "0" * 64,
                "previous_report_hash": previous_hash,
                "chain_length": 1,
                "artifact_hashes": [],
            },
            "limitations": limitations,
        }

        # 9. Compute hashes (zero-then-fill)
        hash_chain, content_hash = self.hash_builder.build(
            report, source_artifacts, previous_hash)

        # 10. Fill real values
        report["meta"]["content_hash"] = content_hash
        report["meta"]["report_id"] = _report_id(content_hash)
        report["hash_chain"] = hash_chain

        return report


# =========================================================================
# CLI
# =========================================================================

def format_summary(report):
    """Format a readable ASCII summary."""
    meta = report.get("meta", {})
    summary = report.get("readiness_summary", {})
    checks = report.get("checks", [])
    monitoring = report.get("monitoring_thresholds", {})
    per_producer = report.get("per_producer_summary", [])

    lines = []
    lines.append("")
    lines.append("=" * 64)
    lines.append("  CONSUMER READINESS CHECKPOINT REPORT")
    lines.append("=" * 64)
    lines.append("  Consumer:  {}".format(meta.get("consumer_id", "")))
    lines.append("  Report ID: {}".format(meta.get("report_id", "")))
    lines.append("  Generated: {}".format(meta.get("generated_at", "")))
    lines.append("-" * 64)
    lines.append("  Verdict:   {}".format(
        summary.get("overall_verdict", "")))
    lines.append("  Score:     {:.2%}".format(
        summary.get("overall_score", 0)))
    lines.append("  Grade:     {}".format(summary.get("grade", "")))
    lines.append("-" * 64)
    lines.append("  Checks:    {} PASS / {} WARN / {} FAIL".format(
        summary.get("checks_passed", 0),
        summary.get("checks_warned", 0),
        summary.get("checks_failed", 0)))
    if summary.get("hard_gate_triggered"):
        lines.append("  ** HARD GATE TRIGGERED -- NOT READY **")
    lines.append("-" * 64)

    # Check detail table
    lines.append("")
    lines.append("  {:<6} {:<28} {:<8} {:<6} {:<6}".format(
        "ID", "Check", "Verdict", "Score", "Weight"))
    lines.append("  " + "-" * 58)
    for c in checks:
        hg = " *" if c.get("hard_gate") else ""
        lines.append("  {:<6} {:<28} {:<8} {:<6} {:<6}".format(
            c["check_id"] + hg,
            c["check_name"][:28],
            c["verdict"],
            "{:.0%}".format(c["score"]),
            "{:.0%}".format(c["weight"])))
    lines.append("  " + "-" * 58)
    lines.append("  * = hard gate")
    lines.append("")

    # Per-producer summary
    if per_producer:
        lines.append("  PER-PRODUCER SUMMARY:")
        lines.append("  " + "-" * 58)
        for pp in per_producer:
            safe_str = "SAFE" if pp.get("integration_safe") else "UNSAFE"
            lines.append("  {} ({}) -- trust={:.3f} acc={:.4f} [{}]".format(
                pp["producer_id"],
                pp.get("trust_verdict", "?"),
                pp.get("trust_score", 0),
                pp.get("accuracy", 0),
                safe_str))
            if pp.get("symbols_missing"):
                lines.append("    Missing symbols: {}".format(
                    pp["symbols_missing"]))
            if pp.get("caveats"):
                for cav in pp["caveats"]:
                    lines.append("    - {}".format(cav))
        lines.append("")

    # Monitoring threshold gaps
    gaps = monitoring.get("gaps", [])
    if gaps:
        lines.append("  MONITORING THRESHOLD GAPS:")
        lines.append("  " + "-" * 58)
        for g in gaps:
            lines.append("  [{severity}] {field}: configured={configured}"
                         " -> recommended={recommended}".format(**g))
            lines.append("    {remediation}".format(**g))
        lines.append("")

    # Blockers
    if summary.get("blockers"):
        lines.append("  BLOCKERS:")
        for b in summary["blockers"]:
            lines.append("    [{}] {}".format(
                b["check_id"], b["description"]))
            rem = b.get("remediation", "")
            if rem:
                # Wrap long remediation text
                while rem:
                    lines.append("         -> {}".format(rem[:72]))
                    rem = rem[72:]
        lines.append("")

    # Warnings
    if summary.get("warnings"):
        lines.append("  WARNINGS:")
        for w in summary["warnings"]:
            lines.append("    [{}] {}".format(
                w["check_id"], w["description"]))
            rem = w.get("remediation", "")
            if rem:
                while rem:
                    lines.append("         -> {}".format(rem[:72]))
                    rem = rem[72:]
        lines.append("")

    lines.append("=" * 64)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Consumer Readiness Checkpoint")
    parser.add_argument(
        "--config-dir",
        help="Directory with consumer_config.json + "
             "producer_manifest.json")
    parser.add_argument(
        "--config",
        help="Path to consumer_config.json")
    parser.add_argument(
        "--producer", action="append",
        help="Path(s) to producer manifest(s)")
    parser.add_argument(
        "--previous-report",
        help="Previous report for hash chain linking")
    parser.add_argument(
        "-o", "--output",
        default="consumer_readiness_report.json")
    parser.add_argument(
        "--summary", action="store_true",
        help="Print summary to stdout")
    parser.add_argument(
        "--json", action="store_true",
        help="Print full JSON to stdout")
    args = parser.parse_args()

    if not args.config_dir and not args.config:
        parser.error("Provide --config-dir or --config")

    builder = ReadinessReportBuilder(
        previous_report_path=args.previous_report)

    if args.config_dir:
        report = builder.build(config_dir=args.config_dir)
    elif args.config:
        report = builder.build(
            config_path=args.config,
            producer_paths=args.producer)
    else:
        parser.error("Provide --config-dir or --config")

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, sort_keys=True)

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))

    if args.summary:
        print(format_summary(report))

    verdict = report["readiness_summary"]["overall_verdict"]
    sys.exit(0 if verdict != "NOT_READY" else 1)


if __name__ == "__main__":
    main()
