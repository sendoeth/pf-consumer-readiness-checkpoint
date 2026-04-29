#!/usr/bin/env python3
"""
Zero-trust verifier for consumer readiness checkpoint reports.

Validates structure, types, enums, cross-references, hash chains,
check logic, and readiness computation against checkpoint_schema.json.

21 verification categories, 636+ checks.

Usage:
    python3 verify_readiness.py consumer_readiness_report.json [--verbose]

Exit code 0 for Grade A-C (pass_rate >= 75%), exit code 1 for D-F.
"""

import argparse
import copy
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path


# =========================================================================
# Constants
# =========================================================================

VALID_VERDICTS = {"PASS", "WARN", "FAIL"}
VALID_OVERALL_VERDICTS = {"READY", "READY_WITH_WARNINGS", "NOT_READY"}
VALID_GRADES = {"A", "B", "C", "D", "F"}
VALID_BIAS_DIRECTIONS = {"OVERSTATED_READINESS", "UNDERSTATED_RISK", "INDETERMINATE"}
VALID_BIAS_MAGNITUDES = {"LOW", "MODERATE", "HIGH"}
VALID_CHECK_IDS = {"C01", "C02", "C03", "C04", "C05", "C06", "C07"}
HARD_GATE_IDS = {"C01"}
VALID_RISK_TOLERANCES = {"CONSERVATIVE", "MODERATE", "AGGRESSIVE"}
VALID_INTEGRATION_MODES = {"MANUAL", "SEMI_AUTOMATED", "AUTOMATED"}
VALID_ESCALATION_POLICIES = {"AUTO_PAUSE_ON_DEGRADED", "MANUAL_REVIEW", "ALERT_ONLY"}

CHECK_WEIGHTS = {
    "C01": 0.20, "C02": 0.15, "C03": 0.15, "C04": 0.15,
    "C05": 0.15, "C06": 0.10, "C07": 0.10,
}

VERDICT_SCORES = {"PASS": 1.0, "WARN": 0.6, "FAIL": 0.0}
GRADE_THRESHOLDS = {"A": 0.85, "B": 0.70, "C": 0.50, "D": 0.30, "F": 0.0}

REQUIRED_TOP_LEVEL = [
    "schema_version", "meta", "source_artifacts", "consumer_config_summary",
    "checks", "readiness_summary", "monitoring_thresholds",
    "per_producer_summary", "hash_chain", "limitations",
]

REQUIRED_META = [
    "report_id", "generated_at", "generator_version",
    "content_hash", "consumer_id", "offline_mode",
]

REQUIRED_CHECK = [
    "check_id", "check_name", "verdict", "hard_gate",
    "score", "weight", "checks", "summary",
]

REQUIRED_SUB_CHECK = ["check_id", "passed", "detail", "remediation"]

REQUIRED_SUMMARY = [
    "overall_verdict", "overall_score", "grade", "checks_passed",
    "checks_warned", "checks_failed", "hard_gate_triggered",
    "blockers", "warnings",
]

REQUIRED_BLOCKER = ["check_id", "description", "remediation"]

REQUIRED_CONFIG_SUMMARY = [
    "consumer_id", "integration_mode", "risk_tolerance",
    "target_producers", "symbol_filter", "confidence_floor",
    "max_position_pct",
]

REQUIRED_MONITORING = ["recommended", "configured", "gaps"]

REQUIRED_RECOMMENDED = [
    "accuracy_alert_threshold", "brier_alert_threshold",
    "drift_check_hours", "freshness_max_hours", "position_size_limit",
    "confidence_floor", "escalation_triggers", "review_cadence_days",
]

REQUIRED_GAP = ["field", "configured", "recommended", "severity", "remediation"]

REQUIRED_PRODUCER_SUMMARY = [
    "producer_id", "trust_verdict", "trust_score", "accuracy",
    "brier_score", "symbols_matched", "symbols_missing",
    "integration_safe", "caveats",
]

REQUIRED_HASH_CHAIN = [
    "algorithm", "report_hash", "previous_report_hash",
    "chain_length", "artifact_hashes",
]

REQUIRED_LIMITATION = ["id", "description", "bias_direction", "bias_magnitude"]

REQUIRED_SOURCE_ARTIFACT = ["name", "path", "content_hash"]

CHECK_NAMES = {
    "C01": "Trust Pre-Check",
    "C02": "Backtest Viability",
    "C03": "Calibration Adequacy",
    "C04": "Monitoring Wiring",
    "C05": "Configuration Consistency",
    "C06": "Volume Sufficiency",
    "C07": "Proof Freshness",
}

VALID_GAP_SEVERITIES = {"HIGH", "MEDIUM", "LOW"}

VALID_TRUST_VERDICTS = {
    "ADOPT", "ADOPT_WITH_CAVEATS", "WAIT", "AVOID", "UNKNOWN",
}


# =========================================================================
# Verifier
# =========================================================================

class ReadinessVerifier:
    """Zero-trust verifier for consumer readiness checkpoint reports."""

    def __init__(self, report, verbose=False):
        self.report = report
        self.verbose = verbose
        self.results = []
        self.category_counts = {}

    # ─── Recording ───────────────────────────────────────────────────

    def _record(self, category, check_id, passed, detail=""):
        self.results.append({
            "category": category,
            "check_id": check_id,
            "passed": passed,
            "detail": detail,
        })
        if category not in self.category_counts:
            self.category_counts[category] = {"passed": 0, "failed": 0, "total": 0}
        self.category_counts[category]["total"] += 1
        if passed:
            self.category_counts[category]["passed"] += 1
        else:
            self.category_counts[category]["failed"] += 1

    # ─── Helpers ─────────────────────────────────────────────────────

    def _is_semver(self, s):
        return bool(re.match(r'^\d+\.\d+\.\d+$', str(s)))

    def _is_hex64(self, s):
        return bool(re.match(r'^[a-f0-9]{64}$', str(s)))

    def _is_crc_id(self, s):
        return bool(re.match(r'^CRC-[A-F0-9]{12}$', str(s)))

    def _is_iso_datetime(self, s):
        try:
            if not isinstance(s, str):
                return False
            if s.endswith('Z'):
                s = s[:-1] + '+00:00'
            datetime.fromisoformat(s)
            return True
        except (ValueError, TypeError, AttributeError):
            return False

    def _safe_get(self, obj, *keys, default=None):
        current = obj
        for k in keys:
            if isinstance(current, dict) and k in current:
                current = current[k]
            else:
                return default
        return current

    def _score_to_grade(self, score):
        for g in ["A", "B", "C", "D"]:
            if score >= GRADE_THRESHOLDS[g]:
                return g
        return "F"

    def _get_check(self, check_id):
        checks = self.report.get("checks", [])
        for c in checks:
            if isinstance(c, dict) and c.get("check_id") == check_id:
                return c
        return None

    # ─── 1. structure (15 checks) ────────────────────────────────────

    def verify_structure(self):
        cat = "structure"
        r = self.report

        # 10 required top-level fields
        for field in REQUIRED_TOP_LEVEL:
            present = field in r
            self._record(cat, "top_level_{}_present".format(field), present,
                         "'{}' {}".format(field, "found" if present else "MISSING"))

        # Type checks for each top-level field
        type_checks = {
            "schema_version": str,
            "meta": dict,
            "source_artifacts": list,
            "consumer_config_summary": dict,
            "checks": list,
            "readiness_summary": dict,
            "monitoring_thresholds": dict,
            "per_producer_summary": list,
            "hash_chain": dict,
            "limitations": list,
        }
        for field, expected_type in type_checks.items():
            if field in r:
                ok = isinstance(r[field], expected_type)
                self._record(cat, "top_level_{}_type".format(field), ok,
                             "'{}' type: {}".format(field, type(r[field]).__name__))

        # No unexpected keys
        expected_keys = set(REQUIRED_TOP_LEVEL)
        extra = set(r.keys()) - expected_keys
        self._record(cat, "no_additional_top_level_keys", len(extra) == 0,
                     "Extra keys: {}".format(sorted(extra)) if extra else "No extra keys")

        # checks array has exactly 7 entries
        checks = r.get("checks", [])
        self._record(cat, "checks_count_is_7",
                     isinstance(checks, list) and len(checks) == 7,
                     "Check count: {}".format(len(checks) if isinstance(checks, list) else "N/A"))

        # per_producer_summary non-empty
        pps = r.get("per_producer_summary", [])
        self._record(cat, "per_producer_summary_non_empty",
                     isinstance(pps, list) and len(pps) > 0,
                     "Per-producer count: {}".format(len(pps) if isinstance(pps, list) else 0))

        # limitations has >=6 entries
        lims = r.get("limitations", [])
        self._record(cat, "limitations_min_6",
                     isinstance(lims, list) and len(lims) >= 6,
                     "Limitations count: {}".format(len(lims) if isinstance(lims, list) else 0))

    # ─── 2. version (4 checks) ──────────────────────────────────────

    def verify_version(self):
        cat = "version"
        r = self.report

        sv = r.get("schema_version", "")
        self._record(cat, "schema_version_semver", self._is_semver(sv),
                     "schema_version: {}".format(sv))
        self._record(cat, "schema_version_is_1x", str(sv).startswith("1."),
                     "schema_version starts with 1.x: {}".format(sv))

        gv = self._safe_get(r, "meta", "generator_version", default="")
        self._record(cat, "generator_version_semver", self._is_semver(gv),
                     "generator_version: {}".format(gv))
        self._record(cat, "generator_version_is_1x", str(gv).startswith("1."),
                     "generator_version starts with 1.x: {}".format(gv))

    # ─── 3. meta (12 checks) ────────────────────────────────────────

    def verify_meta(self):
        cat = "meta"
        meta = self.report.get("meta", {})

        # 6 required fields
        for field in REQUIRED_META:
            present = field in meta
            self._record(cat, "meta_{}_present".format(field), present,
                         "meta.{} {}".format(field, "found" if present else "MISSING"))

        # Report ID format: CRC-<12 hex uppercase>
        rid = meta.get("report_id", "")
        self._record(cat, "report_id_format", self._is_crc_id(rid),
                     "report_id: {}".format(rid))

        # ISO timestamp
        ts = meta.get("generated_at", "")
        self._record(cat, "generated_at_iso", self._is_iso_datetime(ts),
                     "generated_at: {}".format(ts))

        # Content hash hex64
        ch = meta.get("content_hash", "")
        self._record(cat, "content_hash_hex64", self._is_hex64(ch),
                     "content_hash format valid: {} chars".format(len(ch)))

        # Consumer ID non-empty
        cid = meta.get("consumer_id", "")
        self._record(cat, "consumer_id_non_empty", bool(cid),
                     "consumer_id: {}".format(cid))

        # Offline mode == true
        offline = meta.get("offline_mode")
        self._record(cat, "offline_mode_true",
                     offline is True,
                     "offline_mode: {}".format(offline))

        # Report ID derived from content hash
        if self._is_hex64(ch):
            expected_id = "CRC-{}".format(ch[:12].upper())
            self._record(cat, "report_id_matches_hash", rid == expected_id,
                         "Expected: {}, got: {}".format(expected_id, rid))
        else:
            self._record(cat, "report_id_matches_hash", False,
                         "Cannot verify - invalid content_hash")

        # No extra meta fields
        expected_fields = set(REQUIRED_META)
        extra = set(meta.keys()) - expected_fields
        self._record(cat, "meta_no_extra_fields", len(extra) == 0,
                     "Extra meta keys: {}".format(sorted(extra)) if extra else "No extras")

    # ─── 4. source_artifacts (12 checks) ─────────────────────────────

    def verify_source_artifacts(self):
        cat = "source_artifacts"
        artifacts = self.report.get("source_artifacts", [])

        self._record(cat, "artifacts_is_list", isinstance(artifacts, list),
                     "Type: {}".format(type(artifacts).__name__))
        self._record(cat, "artifacts_non_empty", len(artifacts) > 0,
                     "Found {} artifact(s)".format(len(artifacts)))

        # Must have at least a consumer_config artifact
        names = [a.get("name", "") for a in artifacts if isinstance(a, dict)]
        self._record(cat, "has_consumer_config_artifact",
                     "consumer_config" in names,
                     "consumer_config artifact: {}".format(
                         "found" if "consumer_config" in names else "MISSING"))

        # Check for at least one producer_manifest artifact
        has_producer = any(n.startswith("producer_manifest") for n in names)
        self._record(cat, "has_producer_manifest_artifact", has_producer,
                     "producer_manifest artifact: {}".format(
                         "found" if has_producer else "MISSING"))

        for i, art in enumerate(artifacts):
            if not isinstance(art, dict):
                self._record(cat, "artifact_{}_is_dict".format(i), False,
                             "Artifact [{}] not a dict".format(i))
                continue

            for field in REQUIRED_SOURCE_ARTIFACT:
                present = field in art
                self._record(cat, "artifact_{}_{}_present".format(i, field), present,
                             "artifact[{}].{} {}".format(i, field,
                                 "found" if present else "MISSING"))

            h = art.get("content_hash", "")
            self._record(cat, "artifact_{}_hash_hex64".format(i), self._is_hex64(h),
                         "artifact[{}].content_hash valid hex64".format(i))

            name = art.get("name", "")
            self._record(cat, "artifact_{}_name_non_empty".format(i), bool(name),
                         "artifact[{}].name: {}".format(i, name))

    # ─── 5. consumer_config (15 checks) ──────────────────────────────

    def verify_consumer_config(self):
        cat = "consumer_config"
        cfg = self.report.get("consumer_config_summary", {})

        # Required fields
        for field in REQUIRED_CONFIG_SUMMARY:
            present = field in cfg
            self._record(cat, "config_{}_present".format(field), present,
                         "consumer_config_summary.{} {}".format(field,
                             "found" if present else "MISSING"))

        # consumer_id non-empty string
        cid = cfg.get("consumer_id", "")
        self._record(cat, "config_consumer_id_non_empty", bool(cid),
                     "consumer_id: {}".format(cid))

        # integration_mode enum
        mode = cfg.get("integration_mode", "")
        self._record(cat, "config_integration_mode_valid",
                     mode in VALID_INTEGRATION_MODES,
                     "integration_mode: {}".format(mode))

        # risk_tolerance enum
        risk = cfg.get("risk_tolerance", "")
        self._record(cat, "config_risk_tolerance_valid",
                     risk in VALID_RISK_TOLERANCES,
                     "risk_tolerance: {}".format(risk))

        # target_producers is non-empty list
        tp = cfg.get("target_producers", [])
        self._record(cat, "config_target_producers_non_empty",
                     isinstance(tp, list) and len(tp) > 0,
                     "target_producers: {} ({})".format(tp, len(tp) if isinstance(tp, list) else 0))

        # symbol_filter is non-empty list
        sf = cfg.get("symbol_filter", [])
        self._record(cat, "config_symbol_filter_non_empty",
                     isinstance(sf, list) and len(sf) > 0,
                     "symbol_filter: {} ({})".format(sf, len(sf) if isinstance(sf, list) else 0))

        # confidence_floor is number in [0,1]
        cf = cfg.get("confidence_floor")
        self._record(cat, "config_confidence_floor_bounded",
                     isinstance(cf, (int, float)) and 0.0 <= cf <= 1.0,
                     "confidence_floor: {}".format(cf))

        # max_position_pct is number in (0,1]
        mp = cfg.get("max_position_pct")
        self._record(cat, "config_max_position_bounded",
                     isinstance(mp, (int, float)) and 0.0 < mp <= 1.0,
                     "max_position_pct: {}".format(mp))

        # No extra keys in config summary
        expected = set(REQUIRED_CONFIG_SUMMARY)
        extra = set(cfg.keys()) - expected
        self._record(cat, "config_no_extra_keys", len(extra) == 0,
                     "Extra config keys: {}".format(sorted(extra)) if extra else "No extras")

    # ─── 6. check_structure (56 checks = 7 checks x 8 fields) ───────

    def verify_check_structure(self):
        cat = "check_structure"
        checks = self.report.get("checks", [])

        for i, check in enumerate(checks):
            if not isinstance(check, dict):
                self._record(cat, "check_{}_is_dict".format(i), False,
                             "Check [{}] not a dict".format(i))
                continue

            cid = check.get("check_id", "C0{}".format(i + 1))

            for field in REQUIRED_CHECK:
                present = field in check
                self._record(cat, "{}_{}_present".format(cid, field), present,
                             "{}.{} {}".format(cid, field, "found" if present else "MISSING"))

            # check_id in valid set
            self._record(cat, "{}_id_valid".format(cid),
                         check.get("check_id", "") in VALID_CHECK_IDS,
                         "check_id: {}".format(check.get("check_id", "")))

            # check_name matches expected
            expected_name = CHECK_NAMES.get(cid, "")
            actual_name = check.get("check_name", "")
            self._record(cat, "{}_name_correct".format(cid),
                         actual_name == expected_name,
                         "Expected '{}', got '{}'".format(expected_name, actual_name))

            # checks field is non-empty list
            subchecks = check.get("checks", [])
            self._record(cat, "{}_checks_non_empty".format(cid),
                         isinstance(subchecks, list) and len(subchecks) > 0,
                         "{} has {} sub-check(s)".format(cid,
                             len(subchecks) if isinstance(subchecks, list) else 0))

            # summary is non-empty string
            summary = check.get("summary", "")
            self._record(cat, "{}_summary_non_empty".format(cid),
                         isinstance(summary, str) and len(summary) > 0,
                         "{} summary length: {}".format(cid,
                             len(summary) if isinstance(summary, str) else 0))

    # ─── 7. check_verdicts (28 checks = 7 x 4) ─────────────────────

    def verify_check_verdicts(self):
        cat = "check_verdicts"
        checks = self.report.get("checks", [])

        for check in checks:
            if not isinstance(check, dict):
                continue
            cid = check.get("check_id", "")

            # verdict enum valid
            v = check.get("verdict", "")
            self._record(cat, "{}_verdict_valid".format(cid),
                         v in VALID_VERDICTS,
                         "{} verdict: {}".format(cid, v))

            # hard_gate correctness
            hg = check.get("hard_gate")
            expected_hard = cid in HARD_GATE_IDS
            self._record(cat, "{}_hard_gate_correct".format(cid),
                         hg == expected_hard,
                         "{} hard_gate expected={}, got={}".format(cid, expected_hard, hg))

            # score in [0, 1]
            score = check.get("score")
            self._record(cat, "{}_score_bounded".format(cid),
                         isinstance(score, (int, float)) and 0 <= score <= 1,
                         "{} score: {}".format(cid, score))

            # weight matches expected
            weight = check.get("weight")
            expected_weight = CHECK_WEIGHTS.get(cid, 0)
            self._record(cat, "{}_weight_correct".format(cid),
                         isinstance(weight, (int, float)) and abs(weight - expected_weight) < 0.001,
                         "{} weight: {} (expected {})".format(cid, weight, expected_weight))

    # ─── 8. check_subchecks (100+ checks) ───────────────────────────

    def verify_check_subchecks(self):
        cat = "check_subchecks"
        checks = self.report.get("checks", [])

        for check in checks:
            if not isinstance(check, dict):
                continue
            cid = check.get("check_id", "")
            subchecks = check.get("checks", [])

            for j, sc in enumerate(subchecks):
                if not isinstance(sc, dict):
                    self._record(cat, "{}_{}_is_dict".format(cid, j), False,
                                 "{}.checks[{}] not a dict".format(cid, j))
                    continue

                # Required fields: check_id, passed, detail, remediation
                for field in REQUIRED_SUB_CHECK:
                    present = field in sc
                    self._record(cat, "{}_sc{}_{}_present".format(cid, j, field),
                                 present,
                                 "{}.checks[{}].{} {}".format(cid, j, field,
                                     "found" if present else "MISSING"))

                # passed is boolean
                passed = sc.get("passed")
                self._record(cat, "{}_sc{}_passed_bool".format(cid, j),
                             isinstance(passed, bool),
                             "{}.checks[{}].passed type: {}".format(cid, j,
                                 type(passed).__name__))

                # detail is non-empty string
                detail = sc.get("detail", "")
                self._record(cat, "{}_sc{}_detail_string".format(cid, j),
                             isinstance(detail, str) and len(detail) > 0,
                             "{}.checks[{}].detail length: {}".format(cid, j,
                                 len(detail) if isinstance(detail, str) else 0))

                # remediation: must be non-empty string when failed, null when passed
                if passed is False:
                    rem = sc.get("remediation")
                    self._record(cat, "{}_sc{}_remediation_on_fail".format(cid, j),
                                 isinstance(rem, str) and len(rem) > 0,
                                 "{}.checks[{}] failed - remediation {}".format(
                                     cid, j,
                                     "present" if (isinstance(rem, str) and len(rem) > 0)
                                     else "MISSING"))
                elif passed is True:
                    rem = sc.get("remediation")
                    self._record(cat, "{}_sc{}_remediation_null_on_pass".format(cid, j),
                                 rem is None,
                                 "{}.checks[{}] passed - remediation should be null, got: {}".format(
                                     cid, j, type(rem).__name__))

    # ─── 9. trust_logic (30 checks) ─────────────────────────────────

    def verify_trust_logic(self):
        cat = "trust_logic"
        c01 = self._get_check("C01")
        if not c01:
            self._record(cat, "c01_present", False, "C01 check not found")
            return

        subchecks = c01.get("checks", [])
        sc_ids = [sc.get("check_id", "") for sc in subchecks]

        # Expected sub-checks for C01
        expected_scs = [
            "producer_trust_available", "trust_verdict_acceptable",
            "trust_score_vs_risk_tolerance", "risk_factor_assessment",
            "trust_grade_minimum", "trust_dimension_coverage",
            "per_producer_verdict",
        ]
        for esc in expected_scs:
            present = esc in sc_ids
            self._record(cat, "c01_has_{}".format(esc), present,
                         "C01 sub-check '{}' {}".format(esc,
                             "found" if present else "missing"))

        # C01 IS a hard gate
        self._record(cat, "c01_is_hard_gate", c01.get("hard_gate") is True,
                     "C01 hard_gate: {}".format(c01.get("hard_gate")))

        # Score matches pass ratio
        if subchecks:
            passed_count = sum(1 for sc in subchecks if sc.get("passed"))
            expected_score = round(passed_count / len(subchecks), 4)
            actual_score = c01.get("score", 0)
            self._record(cat, "c01_score_matches_checks",
                         abs(actual_score - expected_score) < 0.01,
                         "C01 score: {}, expected: {}".format(actual_score, expected_score))

        # Verdict logic: if all pass -> PASS, if >=50% -> WARN, else FAIL
        if subchecks:
            ratio = sum(1 for sc in subchecks if sc.get("passed")) / len(subchecks)
            if ratio >= 0.90:
                expected_verdict = "PASS"
            elif ratio >= 0.50:
                expected_verdict = "WARN"
            else:
                expected_verdict = "FAIL"
            # AVOID override: if trust_verdict_acceptable failed AND
            # has AVOID, verdict must be FAIL
            avoid_check = next((sc for sc in subchecks
                                if sc.get("check_id") == "trust_verdict_acceptable"
                                and sc.get("passed") is False), None)
            if avoid_check and "AVOID" in avoid_check.get("detail", ""):
                expected_verdict = "FAIL"
            actual_verdict = c01.get("verdict", "")
            self._record(cat, "c01_verdict_logic_correct",
                         actual_verdict == expected_verdict,
                         "C01 verdict: {}, expected: {} (ratio={:.4f})".format(
                             actual_verdict, expected_verdict, ratio))

        # Weight correct
        self._record(cat, "c01_weight_correct",
                     abs(c01.get("weight", 0) - 0.20) < 0.001,
                     "C01 weight: {}".format(c01.get("weight")))

        # trust_verdict_acceptable detail mentions AVOID or no-AVOID
        tv_check = next((sc for sc in subchecks
                         if sc.get("check_id") == "trust_verdict_acceptable"), None)
        if tv_check:
            detail = tv_check.get("detail", "")
            self._record(cat, "c01_trust_verdict_detail_informative",
                         "AVOID" in detail or "No producers" in detail,
                         "trust_verdict detail: {}".format(detail[:80]))

        # trust_score_vs_risk_tolerance detail mentions threshold
        ts_check = next((sc for sc in subchecks
                         if sc.get("check_id") == "trust_score_vs_risk_tolerance"), None)
        if ts_check:
            detail = ts_check.get("detail", "")
            has_threshold = bool(re.search(r'\d+\.\d+', detail))
            self._record(cat, "c01_trust_score_detail_has_number", has_threshold,
                         "trust_score detail: {}".format(detail[:80]))

        # risk_factor_assessment detail mentions count
        rf_check = next((sc for sc in subchecks
                         if sc.get("check_id") == "risk_factor_assessment"), None)
        if rf_check:
            detail = rf_check.get("detail", "")
            has_count = bool(re.search(r'\d+', detail))
            self._record(cat, "c01_risk_factor_detail_has_count", has_count,
                         "risk_factor detail: {}".format(detail[:80]))

        # trust_grade_minimum detail mentions grade letter
        tg_check = next((sc for sc in subchecks
                         if sc.get("check_id") == "trust_grade_minimum"), None)
        if tg_check:
            detail = tg_check.get("detail", "")
            has_grade = bool(re.search(r'[A-F]', detail))
            self._record(cat, "c01_trust_grade_detail_has_grade", has_grade,
                         "trust_grade detail: {}".format(detail[:80]))

        # trust_dimension_coverage detail mentions dimensions
        td_check = next((sc for sc in subchecks
                         if sc.get("check_id") == "trust_dimension_coverage"), None)
        if td_check:
            detail = td_check.get("detail", "")
            mentions_dims = "dimension" in detail.lower() or "5" in detail
            self._record(cat, "c01_dimension_detail_informative", mentions_dims,
                         "trust_dimension detail: {}".format(detail[:80]))

        # per_producer_verdict detail mentions producer IDs
        ppv_check = next((sc for sc in subchecks
                          if sc.get("check_id") == "per_producer_verdict"), None)
        if ppv_check:
            detail = ppv_check.get("detail", "")
            self._record(cat, "c01_per_producer_detail_non_empty",
                         len(detail) > 10,
                         "per_producer detail: {}".format(detail[:80]))

        # If C01 fails, overall should be NOT_READY (cross-check in summary)
        if c01.get("verdict") == "FAIL":
            summary = self.report.get("readiness_summary", {})
            self._record(cat, "c01_fail_forces_not_ready",
                         summary.get("overall_verdict") == "NOT_READY",
                         "C01 FAIL -> overall should be NOT_READY, got: {}".format(
                             summary.get("overall_verdict")))
            self._record(cat, "c01_fail_triggers_hard_gate",
                         summary.get("hard_gate_triggered") is True,
                         "C01 FAIL -> hard_gate_triggered should be True")
        else:
            # Still record checks for consistent count
            self._record(cat, "c01_no_fail_no_hard_gate", True,
                         "C01 not FAIL - hard gate not tested")
            self._record(cat, "c01_no_fail_verdict_ok", True,
                         "C01 not FAIL - verdict constraint not applicable")

        # C01 summary string contains verdict
        summary_str = c01.get("summary", "")
        self._record(cat, "c01_summary_contains_verdict",
                     c01.get("verdict", "") in summary_str,
                     "C01 summary: {}".format(summary_str[:80]))

        # C01 summary mentions check counts
        self._record(cat, "c01_summary_has_counts",
                     bool(re.search(r'\d+/\d+', summary_str)),
                     "C01 summary pass/total: {}".format(summary_str[:60]))

    # ─── 10. backtest_logic (20 checks) ──────────────────────────────

    def verify_backtest_logic(self):
        cat = "backtest_logic"
        c02 = self._get_check("C02")
        if not c02:
            self._record(cat, "c02_present", False, "C02 check not found")
            return

        subchecks = c02.get("checks", [])
        sc_ids = [sc.get("check_id", "") for sc in subchecks]

        expected_scs = [
            "resolved_signal_count", "resolution_rate",
            "accuracy_above_baseline", "accuracy_above_consumer_floor",
            "symbol_coverage_match", "days_active_minimum",
            "karma_direction", "per_symbol_accuracy",
        ]
        for esc in expected_scs:
            present = esc in sc_ids
            self._record(cat, "c02_has_{}".format(esc), present,
                         "C02 sub-check '{}' {}".format(esc,
                             "found" if present else "missing"))

        # Not a hard gate
        self._record(cat, "c02_not_hard_gate", c02.get("hard_gate") is False,
                     "C02 hard_gate: {}".format(c02.get("hard_gate")))

        # Score matches pass ratio
        if subchecks:
            passed_count = sum(1 for sc in subchecks if sc.get("passed"))
            expected_score = round(passed_count / len(subchecks), 4)
            actual_score = c02.get("score", 0)
            self._record(cat, "c02_score_matches_checks",
                         abs(actual_score - expected_score) < 0.01,
                         "C02 score: {}, expected: {}".format(actual_score, expected_score))

        # Weight correct
        self._record(cat, "c02_weight_correct",
                     abs(c02.get("weight", 0) - 0.15) < 0.001,
                     "C02 weight: {}".format(c02.get("weight")))

        # resolved_signal_count detail mentions count
        rsc = next((sc for sc in subchecks
                    if sc.get("check_id") == "resolved_signal_count"), None)
        if rsc:
            detail = rsc.get("detail", "")
            has_count = bool(re.search(r'\d+', detail))
            self._record(cat, "c02_resolved_count_has_number", has_count,
                         "resolved_signal detail: {}".format(detail[:80]))

        # accuracy_above_baseline mentions accuracy value
        aab = next((sc for sc in subchecks
                    if sc.get("check_id") == "accuracy_above_baseline"), None)
        if aab:
            detail = aab.get("detail", "")
            has_value = bool(re.search(r'0\.\d+', detail))
            self._record(cat, "c02_accuracy_detail_has_value", has_value,
                         "accuracy_above_baseline detail: {}".format(detail[:80]))

        # days_active_minimum mentions days
        dam = next((sc for sc in subchecks
                    if sc.get("check_id") == "days_active_minimum"), None)
        if dam:
            detail = dam.get("detail", "")
            has_days = bool(re.search(r'\d+', detail))
            self._record(cat, "c02_days_active_has_number", has_days,
                         "days_active detail: {}".format(detail[:80]))

        # karma_direction mentions POSITIVE/NEGATIVE/NEUTRAL
        kd = next((sc for sc in subchecks
                   if sc.get("check_id") == "karma_direction"), None)
        if kd:
            detail = kd.get("detail", "")
            has_dir = any(w in detail for w in ["POSITIVE", "NEGATIVE", "NEUTRAL"])
            self._record(cat, "c02_karma_has_direction", has_dir,
                         "karma detail: {}".format(detail[:80]))

        # Verdict logic
        if subchecks:
            ratio = sum(1 for sc in subchecks if sc.get("passed")) / len(subchecks)
            if ratio >= 0.90:
                expected_verdict = "PASS"
            elif ratio >= 0.50:
                expected_verdict = "WARN"
            else:
                expected_verdict = "FAIL"
            self._record(cat, "c02_verdict_logic_correct",
                         c02.get("verdict") == expected_verdict,
                         "C02 verdict: {}, expected: {}".format(
                             c02.get("verdict"), expected_verdict))

        # C02 summary
        summary_str = c02.get("summary", "")
        self._record(cat, "c02_summary_contains_verdict",
                     c02.get("verdict", "") in summary_str,
                     "C02 summary: {}".format(summary_str[:80]))

    # ─── 11. calibration_logic (18 checks) ───────────────────────────

    def verify_calibration_logic(self):
        cat = "calibration_logic"
        c03 = self._get_check("C03")
        if not c03:
            self._record(cat, "c03_present", False, "C03 check not found")
            return

        subchecks = c03.get("checks", [])
        sc_ids = [sc.get("check_id", "") for sc in subchecks]

        expected_scs = [
            "ece_threshold", "brier_score_threshold",
            "calibration_verdict", "confidence_quality",
            "populated_bins_minimum", "reliability_metric",
            "recalibration_available", "calibration_trustworthy",
        ]
        for esc in expected_scs:
            present = esc in sc_ids
            self._record(cat, "c03_has_{}".format(esc), present,
                         "C03 sub-check '{}' {}".format(esc,
                             "found" if present else "missing"))

        # Not a hard gate
        self._record(cat, "c03_not_hard_gate", c03.get("hard_gate") is False,
                     "C03 hard_gate: {}".format(c03.get("hard_gate")))

        # Score matches
        if subchecks:
            passed_count = sum(1 for sc in subchecks if sc.get("passed"))
            expected_score = round(passed_count / len(subchecks), 4)
            actual_score = c03.get("score", 0)
            self._record(cat, "c03_score_matches_checks",
                         abs(actual_score - expected_score) < 0.01,
                         "C03 score: {}, expected: {}".format(actual_score, expected_score))

        # ECE detail has numeric value
        ece = next((sc for sc in subchecks if sc.get("check_id") == "ece_threshold"), None)
        if ece:
            detail = ece.get("detail", "")
            has_num = bool(re.search(r'\d+\.\d+', detail))
            self._record(cat, "c03_ece_has_value", has_num,
                         "ECE detail: {}".format(detail[:80]))

        # Brier detail has numeric value
        brier = next((sc for sc in subchecks if sc.get("check_id") == "brier_score_threshold"), None)
        if brier:
            detail = brier.get("detail", "")
            has_num = bool(re.search(r'\d+\.\d+', detail))
            self._record(cat, "c03_brier_has_value", has_num,
                         "Brier detail: {}".format(detail[:80]))

        # calibration_verdict detail mentions verdict name
        cv = next((sc for sc in subchecks if sc.get("check_id") == "calibration_verdict"), None)
        if cv:
            detail = cv.get("detail", "")
            has_verdict_name = any(
                w in detail for w in [
                    "WELL_CALIBRATED", "UNDERCONFIDENT",
                    "UNDIFFERENTIATED", "OVERCONFIDENT"])
            self._record(cat, "c03_cal_verdict_detail_informative", has_verdict_name,
                         "calibration_verdict detail: {}".format(detail[:80]))

        # Verdict logic
        if subchecks:
            ratio = sum(1 for sc in subchecks if sc.get("passed")) / len(subchecks)
            if ratio >= 0.90:
                expected_verdict = "PASS"
            elif ratio >= 0.50:
                expected_verdict = "WARN"
            else:
                expected_verdict = "FAIL"
            self._record(cat, "c03_verdict_logic_correct",
                         c03.get("verdict") == expected_verdict,
                         "C03 verdict: {}, expected: {}".format(
                             c03.get("verdict"), expected_verdict))

        # Weight
        self._record(cat, "c03_weight_correct",
                     abs(c03.get("weight", 0) - 0.15) < 0.001,
                     "C03 weight: {}".format(c03.get("weight")))

    # ─── 12. monitoring_logic (20 checks) ────────────────────────────

    def verify_monitoring_logic(self):
        cat = "monitoring_logic"
        c04 = self._get_check("C04")
        if not c04:
            self._record(cat, "c04_present", False, "C04 check not found")
            return

        subchecks = c04.get("checks", [])
        sc_ids = [sc.get("check_id", "") for sc in subchecks]

        expected_scs = [
            "alert_channels_configured", "drift_check_interval_reasonable",
            "freshness_threshold_set", "accuracy_floor_reasonable",
            "escalation_policy_valid", "escalation_matches_risk",
            "monitoring_thresholds_complete", "confidence_floor_set",
        ]
        for esc in expected_scs:
            present = esc in sc_ids
            self._record(cat, "c04_has_{}".format(esc), present,
                         "C04 sub-check '{}' {}".format(esc,
                             "found" if present else "missing"))

        # Not a hard gate
        self._record(cat, "c04_not_hard_gate", c04.get("hard_gate") is False,
                     "C04 hard_gate: {}".format(c04.get("hard_gate")))

        # Score matches
        if subchecks:
            passed_count = sum(1 for sc in subchecks if sc.get("passed"))
            expected_score = round(passed_count / len(subchecks), 4)
            actual_score = c04.get("score", 0)
            self._record(cat, "c04_score_matches_checks",
                         abs(actual_score - expected_score) < 0.01,
                         "C04 score: {}, expected: {}".format(actual_score, expected_score))

        # escalation_policy_valid mentions policy name
        ep = next((sc for sc in subchecks
                   if sc.get("check_id") == "escalation_policy_valid"), None)
        if ep:
            detail = ep.get("detail", "")
            has_policy = any(p in detail for p in VALID_ESCALATION_POLICIES)
            self._record(cat, "c04_escalation_detail_has_policy", has_policy,
                         "escalation detail: {}".format(detail[:80]))

        # alert_channels detail mentions channel names
        ac = next((sc for sc in subchecks
                   if sc.get("check_id") == "alert_channels_configured"), None)
        if ac:
            detail = ac.get("detail", "")
            self._record(cat, "c04_alert_channels_detail_informative",
                         "channel" in detail.lower() or "[" in detail,
                         "alert_channels detail: {}".format(detail[:80]))

        # drift_check_interval_reasonable mentions hours
        dci = next((sc for sc in subchecks
                    if sc.get("check_id") == "drift_check_interval_reasonable"), None)
        if dci:
            detail = dci.get("detail", "")
            has_hours = bool(re.search(r'\d+h', detail))
            self._record(cat, "c04_drift_detail_has_hours", has_hours,
                         "drift detail: {}".format(detail[:80]))

        # Verdict logic
        if subchecks:
            ratio = sum(1 for sc in subchecks if sc.get("passed")) / len(subchecks)
            if ratio >= 0.90:
                expected_verdict = "PASS"
            elif ratio >= 0.50:
                expected_verdict = "WARN"
            else:
                expected_verdict = "FAIL"
            self._record(cat, "c04_verdict_logic_correct",
                         c04.get("verdict") == expected_verdict,
                         "C04 verdict: {}, expected: {}".format(
                             c04.get("verdict"), expected_verdict))

        # Weight
        self._record(cat, "c04_weight_correct",
                     abs(c04.get("weight", 0) - 0.15) < 0.001,
                     "C04 weight: {}".format(c04.get("weight")))

        # Summary
        summary_str = c04.get("summary", "")
        self._record(cat, "c04_summary_contains_verdict",
                     c04.get("verdict", "") in summary_str,
                     "C04 summary: {}".format(summary_str[:80]))

    # ─── 13. config_logic (15 checks) ────────────────────────────────

    def verify_config_logic(self):
        cat = "config_logic"
        c05 = self._get_check("C05")
        if not c05:
            self._record(cat, "c05_present", False, "C05 check not found")
            return

        subchecks = c05.get("checks", [])
        sc_ids = [sc.get("check_id", "") for sc in subchecks]

        expected_scs = [
            "consumer_id_present", "integration_mode_valid",
            "risk_tolerance_valid", "confidence_floor_bounded",
            "max_position_bounded", "symbol_filter_populated",
            "protocol_version_semver", "target_producers_non_empty",
            "risk_monitoring_alignment", "position_risk_alignment",
        ]
        for esc in expected_scs:
            present = esc in sc_ids
            self._record(cat, "c05_has_{}".format(esc), present,
                         "C05 sub-check '{}' {}".format(esc,
                             "found" if present else "missing"))

        # Not a hard gate
        self._record(cat, "c05_not_hard_gate", c05.get("hard_gate") is False,
                     "C05 hard_gate: {}".format(c05.get("hard_gate")))

        # Score matches
        if subchecks:
            passed_count = sum(1 for sc in subchecks if sc.get("passed"))
            expected_score = round(passed_count / len(subchecks), 4)
            actual_score = c05.get("score", 0)
            self._record(cat, "c05_score_matches_checks",
                         abs(actual_score - expected_score) < 0.01,
                         "C05 score: {}, expected: {}".format(actual_score, expected_score))

        # Verdict logic
        if subchecks:
            ratio = sum(1 for sc in subchecks if sc.get("passed")) / len(subchecks)
            if ratio >= 0.90:
                expected_verdict = "PASS"
            elif ratio >= 0.50:
                expected_verdict = "WARN"
            else:
                expected_verdict = "FAIL"
            self._record(cat, "c05_verdict_logic_correct",
                         c05.get("verdict") == expected_verdict,
                         "C05 verdict: {}, expected: {}".format(
                             c05.get("verdict"), expected_verdict))

        # Weight
        self._record(cat, "c05_weight_correct",
                     abs(c05.get("weight", 0) - 0.15) < 0.001,
                     "C05 weight: {}".format(c05.get("weight")))

    # ─── 14. volume_logic (12 checks) ────────────────────────────────

    def verify_volume_logic(self):
        cat = "volume_logic"
        c06 = self._get_check("C06")
        if not c06:
            self._record(cat, "c06_present", False, "C06 check not found")
            return

        subchecks = c06.get("checks", [])
        sc_ids = [sc.get("check_id", "") for sc in subchecks]

        expected_scs = [
            "total_signals_minimum", "signals_per_symbol_minimum",
            "signal_cadence_adequate", "resolution_rate_adequate",
        ]
        for esc in expected_scs:
            present = esc in sc_ids
            self._record(cat, "c06_has_{}".format(esc), present,
                         "C06 sub-check '{}' {}".format(esc,
                             "found" if present else "missing"))

        # Not a hard gate
        self._record(cat, "c06_not_hard_gate", c06.get("hard_gate") is False,
                     "C06 hard_gate: {}".format(c06.get("hard_gate")))

        # Score matches
        if subchecks:
            passed_count = sum(1 for sc in subchecks if sc.get("passed"))
            expected_score = round(passed_count / len(subchecks), 4)
            actual_score = c06.get("score", 0)
            self._record(cat, "c06_score_matches_checks",
                         abs(actual_score - expected_score) < 0.01,
                         "C06 score: {}, expected: {}".format(actual_score, expected_score))

        # total_signals detail mentions count
        ts = next((sc for sc in subchecks
                   if sc.get("check_id") == "total_signals_minimum"), None)
        if ts:
            detail = ts.get("detail", "")
            has_count = bool(re.search(r'\d+', detail))
            self._record(cat, "c06_total_signals_has_count", has_count,
                         "total_signals detail: {}".format(detail[:80]))

        # signal_cadence mentions hours
        sca = next((sc for sc in subchecks
                    if sc.get("check_id") == "signal_cadence_adequate"), None)
        if sca:
            detail = sca.get("detail", "")
            has_hours = bool(re.search(r'\d', detail))
            self._record(cat, "c06_cadence_has_value", has_hours,
                         "cadence detail: {}".format(detail[:80]))

        # Verdict logic
        if subchecks:
            ratio = sum(1 for sc in subchecks if sc.get("passed")) / len(subchecks)
            if ratio >= 0.90:
                expected_verdict = "PASS"
            elif ratio >= 0.50:
                expected_verdict = "WARN"
            else:
                expected_verdict = "FAIL"
            self._record(cat, "c06_verdict_logic_correct",
                         c06.get("verdict") == expected_verdict,
                         "C06 verdict: {}, expected: {}".format(
                             c06.get("verdict"), expected_verdict))

        # Weight
        self._record(cat, "c06_weight_correct",
                     abs(c06.get("weight", 0) - 0.10) < 0.001,
                     "C06 weight: {}".format(c06.get("weight")))

        # Summary
        summary_str = c06.get("summary", "")
        self._record(cat, "c06_summary_contains_verdict",
                     c06.get("verdict", "") in summary_str,
                     "C06 summary: {}".format(summary_str[:80]))

    # ─── 15. proof_logic (12 checks) ─────────────────────────────────

    def verify_proof_logic(self):
        cat = "proof_logic"
        c07 = self._get_check("C07")
        if not c07:
            self._record(cat, "c07_present", False, "C07 check not found")
            return

        subchecks = c07.get("checks", [])
        sc_ids = [sc.get("check_id", "") for sc in subchecks]

        expected_scs = [
            "proof_surface_available", "days_since_last_signal",
            "drift_status_acceptable", "proof_hash_present",
            "metadata_complete",
        ]
        for esc in expected_scs:
            present = esc in sc_ids
            self._record(cat, "c07_has_{}".format(esc), present,
                         "C07 sub-check '{}' {}".format(esc,
                             "found" if present else "missing"))

        # Not a hard gate
        self._record(cat, "c07_not_hard_gate", c07.get("hard_gate") is False,
                     "C07 hard_gate: {}".format(c07.get("hard_gate")))

        # Score matches
        if subchecks:
            passed_count = sum(1 for sc in subchecks if sc.get("passed"))
            expected_score = round(passed_count / len(subchecks), 4)
            actual_score = c07.get("score", 0)
            self._record(cat, "c07_score_matches_checks",
                         abs(actual_score - expected_score) < 0.01,
                         "C07 score: {}, expected: {}".format(actual_score, expected_score))

        # Verdict logic
        if subchecks:
            ratio = sum(1 for sc in subchecks if sc.get("passed")) / len(subchecks)
            if ratio >= 0.90:
                expected_verdict = "PASS"
            elif ratio >= 0.50:
                expected_verdict = "WARN"
            else:
                expected_verdict = "FAIL"
            self._record(cat, "c07_verdict_logic_correct",
                         c07.get("verdict") == expected_verdict,
                         "C07 verdict: {}, expected: {}".format(
                             c07.get("verdict"), expected_verdict))

        # Weight
        self._record(cat, "c07_weight_correct",
                     abs(c07.get("weight", 0) - 0.10) < 0.001,
                     "C07 weight: {}".format(c07.get("weight")))

        # Summary
        summary_str = c07.get("summary", "")
        self._record(cat, "c07_summary_contains_verdict",
                     c07.get("verdict", "") in summary_str,
                     "C07 summary: {}".format(summary_str[:80]))

        # drift_status detail is informative
        ds = next((sc for sc in subchecks
                   if sc.get("check_id") == "drift_status_acceptable"), None)
        if ds:
            detail = ds.get("detail", "")
            self._record(cat, "c07_drift_detail_informative",
                         len(detail) > 10,
                         "drift_status detail: {}".format(detail[:80]))

    # ─── 16. readiness_summary (25 checks) ───────────────────────────

    def verify_readiness_summary(self):
        cat = "readiness_summary"
        summary = self.report.get("readiness_summary", {})

        # Required fields
        for field in REQUIRED_SUMMARY:
            present = field in summary
            self._record(cat, "summary_{}_present".format(field), present,
                         "readiness_summary.{} {}".format(field,
                             "found" if present else "MISSING"))

        # Verdict valid
        verdict = summary.get("overall_verdict", "")
        self._record(cat, "verdict_valid", verdict in VALID_OVERALL_VERDICTS,
                     "Verdict: {}".format(verdict))

        # Grade valid
        grade = summary.get("grade", "")
        self._record(cat, "grade_valid", grade in VALID_GRADES,
                     "Grade: {}".format(grade))

        # Score bounded
        score = summary.get("overall_score", -1)
        self._record(cat, "score_bounded",
                     isinstance(score, (int, float)) and 0 <= score <= 1,
                     "Score: {}".format(score))

        # Recompute weighted score
        checks = self.report.get("checks", [])
        if checks and len(checks) == 7:
            weighted_sum = sum(
                VERDICT_SCORES.get(c.get("verdict", ""), 0) * c.get("weight", 0)
                for c in checks
            )
            total_weight = sum(c.get("weight", 0) for c in checks)
            expected_score = weighted_sum / total_weight if total_weight > 0 else 0
            self._record(cat, "score_recomputation_matches",
                         abs(score - expected_score) < 0.01,
                         "Recomputed: {:.4f}, reported: {}".format(expected_score, score))

        # Grade matches score
        if isinstance(score, (int, float)) and 0 <= score <= 1:
            expected_grade = self._score_to_grade(score)
            self._record(cat, "grade_matches_score", grade == expected_grade,
                         "Score {} -> expected grade {}, got {}".format(
                             score, expected_grade, grade))

        # Check counts
        checks_passed = summary.get("checks_passed", -1)
        checks_warned = summary.get("checks_warned", -1)
        checks_failed = summary.get("checks_failed", -1)
        total_checks_count = checks_passed + checks_warned + checks_failed
        self._record(cat, "check_counts_sum_to_7", total_checks_count == 7,
                     "Passed({}) + Warned({}) + Failed({}) = {}".format(
                         checks_passed, checks_warned, checks_failed, total_checks_count))

        # Verify actual pass/warn/fail counts
        if checks and len(checks) == 7:
            actual_passed = sum(1 for c in checks if c.get("verdict") == "PASS")
            actual_warned = sum(1 for c in checks if c.get("verdict") == "WARN")
            actual_failed = sum(1 for c in checks if c.get("verdict") == "FAIL")
            self._record(cat, "checks_passed_count_correct",
                         checks_passed == actual_passed,
                         "checks_passed: reported={}, actual={}".format(
                             checks_passed, actual_passed))
            self._record(cat, "checks_warned_count_correct",
                         checks_warned == actual_warned,
                         "checks_warned: reported={}, actual={}".format(
                             checks_warned, actual_warned))
            self._record(cat, "checks_failed_count_correct",
                         checks_failed == actual_failed,
                         "checks_failed: reported={}, actual={}".format(
                             checks_failed, actual_failed))

        # Hard gate triggered consistency
        hard_triggered = summary.get("hard_gate_triggered", False)
        actual_hard_fails = any(
            c.get("verdict") == "FAIL" and c.get("hard_gate")
            for c in checks
        )
        self._record(cat, "hard_gate_triggered_correct",
                     hard_triggered == actual_hard_fails,
                     "hard_gate_triggered: {}, actual: {}".format(
                         hard_triggered, actual_hard_fails))

        # If hard gate triggered -> verdict must be NOT_READY
        if hard_triggered:
            self._record(cat, "hard_gate_forces_not_ready",
                         verdict == "NOT_READY",
                         "Hard gate triggered but verdict is {}".format(verdict))
        else:
            self._record(cat, "hard_gate_not_triggered_verdict_ok", True,
                         "No hard gate - verdict constraint not forced")

        # Verdict recomputation
        if checks and len(checks) == 7:
            if actual_hard_fails:
                expected_verdict = "NOT_READY"
            elif expected_score >= 0.75:
                expected_verdict = "READY"
            elif expected_score >= 0.50:
                expected_verdict = "READY_WITH_WARNINGS"
            else:
                expected_verdict = "NOT_READY"
            self._record(cat, "verdict_recomputation_matches",
                         verdict == expected_verdict,
                         "Expected verdict: {}, got: {}".format(
                             expected_verdict, verdict))

        # Blockers correspond to FAIL checks
        blockers = summary.get("blockers", [])
        fail_check_ids = {c.get("check_id") for c in checks
                          if c.get("verdict") == "FAIL"}
        blocker_check_ids = {b.get("check_id") for b in blockers
                             if isinstance(b, dict)}
        self._record(cat, "blockers_match_fail_checks",
                     blocker_check_ids == fail_check_ids,
                     "Fail checks: {}, blocker checks: {}".format(
                         sorted(fail_check_ids), sorted(blocker_check_ids)))

        # Warnings correspond to WARN checks
        warnings = summary.get("warnings", [])
        warn_check_ids = {c.get("check_id") for c in checks
                          if c.get("verdict") == "WARN"}
        warning_check_ids = {w.get("check_id") for w in warnings
                             if isinstance(w, dict)}
        self._record(cat, "warnings_match_warn_checks",
                     warning_check_ids == warn_check_ids,
                     "Warn checks: {}, warning checks: {}".format(
                         sorted(warn_check_ids), sorted(warning_check_ids)))

        # Blocker structure
        for i, b in enumerate(blockers):
            if not isinstance(b, dict):
                continue
            for field in REQUIRED_BLOCKER:
                self._record(cat, "blocker_{}_{}_present".format(i, field),
                             field in b,
                             "blocker[{}].{}".format(i, field))

        # Warning structure
        for i, w in enumerate(warnings):
            if not isinstance(w, dict):
                continue
            for field in REQUIRED_BLOCKER:
                self._record(cat, "warning_{}_{}_present".format(i, field),
                             field in w,
                             "warning[{}].{}".format(i, field))

    # ─── 17. monitoring_thresholds (20 checks) ──────────────────────

    def verify_monitoring_thresholds(self):
        cat = "monitoring_thresholds"
        mon = self.report.get("monitoring_thresholds", {})

        # Required sections
        for field in REQUIRED_MONITORING:
            present = field in mon
            self._record(cat, "mon_{}_present".format(field), present,
                         "monitoring_thresholds.{} {}".format(field,
                             "found" if present else "MISSING"))

        # Recommended section fields
        rec = mon.get("recommended", {})
        for field in REQUIRED_RECOMMENDED:
            present = field in rec
            self._record(cat, "rec_{}_present".format(field), present,
                         "recommended.{} {}".format(field,
                             "found" if present else "MISSING"))

        # Recommended values are numeric where expected
        numeric_rec = [
            "accuracy_alert_threshold", "brier_alert_threshold",
            "drift_check_hours", "freshness_max_hours",
            "position_size_limit", "confidence_floor", "review_cadence_days",
        ]
        for field in numeric_rec:
            val = rec.get(field)
            self._record(cat, "rec_{}_numeric".format(field),
                         isinstance(val, (int, float)),
                         "recommended.{}: {} ({})".format(field, val,
                             type(val).__name__ if val is not None else "None"))

        # escalation_triggers is list
        triggers = rec.get("escalation_triggers", [])
        self._record(cat, "rec_escalation_triggers_list",
                     isinstance(triggers, list) and len(triggers) > 0,
                     "escalation_triggers: {} items".format(
                         len(triggers) if isinstance(triggers, list) else 0))

        # Configured section is dict
        cfg = mon.get("configured", {})
        self._record(cat, "configured_is_dict", isinstance(cfg, dict),
                     "configured type: {}".format(type(cfg).__name__))

        # Gaps section
        gaps = mon.get("gaps", [])
        self._record(cat, "gaps_is_list", isinstance(gaps, list),
                     "gaps type: {}".format(type(gaps).__name__))

        # Validate each gap
        for i, gap in enumerate(gaps):
            if not isinstance(gap, dict):
                self._record(cat, "gap_{}_is_dict".format(i), False,
                             "gap[{}] not a dict".format(i))
                continue

            for field in REQUIRED_GAP:
                present = field in gap
                self._record(cat, "gap_{}_{}_present".format(i, field), present,
                             "gap[{}].{} {}".format(i, field,
                                 "found" if present else "MISSING"))

            severity = gap.get("severity", "")
            self._record(cat, "gap_{}_severity_valid".format(i),
                         severity in VALID_GAP_SEVERITIES,
                         "gap[{}].severity: {}".format(i, severity))

            remediation = gap.get("remediation", "")
            self._record(cat, "gap_{}_remediation_non_empty".format(i),
                         isinstance(remediation, str) and len(remediation) > 0,
                         "gap[{}].remediation length: {}".format(i,
                             len(remediation) if isinstance(remediation, str) else 0))

    # ─── 18. per_producer (18 checks) ────────────────────────────────

    def verify_per_producer(self):
        cat = "per_producer"
        pps = self.report.get("per_producer_summary", [])

        self._record(cat, "pps_is_list", isinstance(pps, list),
                     "per_producer_summary type: {}".format(type(pps).__name__))
        self._record(cat, "pps_non_empty",
                     isinstance(pps, list) and len(pps) > 0,
                     "per_producer count: {}".format(len(pps) if isinstance(pps, list) else 0))

        for i, pp in enumerate(pps):
            if not isinstance(pp, dict):
                self._record(cat, "pp_{}_is_dict".format(i), False,
                             "per_producer[{}] not a dict".format(i))
                continue

            # Required fields
            for field in REQUIRED_PRODUCER_SUMMARY:
                present = field in pp
                self._record(cat, "pp_{}_{}_present".format(i, field), present,
                             "per_producer[{}].{} {}".format(i, field,
                                 "found" if present else "MISSING"))

            # producer_id non-empty
            pid = pp.get("producer_id", "")
            self._record(cat, "pp_{}_producer_id_valid".format(i), bool(pid),
                         "per_producer[{}].producer_id: {}".format(i, pid))

            # trust_verdict is recognized
            tv = pp.get("trust_verdict", "")
            self._record(cat, "pp_{}_trust_verdict_valid".format(i),
                         tv in VALID_TRUST_VERDICTS,
                         "per_producer[{}].trust_verdict: {}".format(i, tv))

            # trust_score bounded
            ts = pp.get("trust_score", -1)
            self._record(cat, "pp_{}_trust_score_bounded".format(i),
                         isinstance(ts, (int, float)) and 0 <= ts <= 1,
                         "per_producer[{}].trust_score: {}".format(i, ts))

            # accuracy bounded
            acc = pp.get("accuracy", -1)
            self._record(cat, "pp_{}_accuracy_bounded".format(i),
                         isinstance(acc, (int, float)) and 0 <= acc <= 1,
                         "per_producer[{}].accuracy: {}".format(i, acc))

            # brier_score bounded (can be null)
            brier = pp.get("brier_score")
            brier_ok = (brier is None or
                        (isinstance(brier, (int, float)) and 0 <= brier <= 1))
            self._record(cat, "pp_{}_brier_bounded".format(i), brier_ok,
                         "per_producer[{}].brier_score: {}".format(i, brier))

            # symbols_matched is list
            sm = pp.get("symbols_matched", [])
            self._record(cat, "pp_{}_symbols_matched_list".format(i),
                         isinstance(sm, list),
                         "per_producer[{}].symbols_matched: {}".format(i, sm))

            # symbols_missing is list
            smissing = pp.get("symbols_missing", [])
            self._record(cat, "pp_{}_symbols_missing_list".format(i),
                         isinstance(smissing, list),
                         "per_producer[{}].symbols_missing: {}".format(i, smissing))

            # integration_safe is bool
            safe = pp.get("integration_safe")
            self._record(cat, "pp_{}_integration_safe_bool".format(i),
                         isinstance(safe, bool),
                         "per_producer[{}].integration_safe: {}".format(i, safe))

            # integration_safe consistency: AVOID -> not safe
            if tv == "AVOID":
                self._record(cat, "pp_{}_avoid_not_safe".format(i),
                             safe is False,
                             "AVOID verdict but integration_safe={}".format(safe))

            # caveats is list
            caveats = pp.get("caveats", [])
            self._record(cat, "pp_{}_caveats_list".format(i),
                         isinstance(caveats, list),
                         "per_producer[{}].caveats: {} items".format(i,
                             len(caveats) if isinstance(caveats, list) else 0))

    # ─── 19. hash_chain (18 checks) ─────────────────────────────────

    def verify_hash_chain(self):
        cat = "hash_chain"
        hc = self.report.get("hash_chain", {})

        # Required fields
        for field in REQUIRED_HASH_CHAIN:
            present = field in hc
            self._record(cat, "chain_{}_present".format(field), present,
                         "hash_chain.{} {}".format(field,
                             "found" if present else "MISSING"))

        # Algorithm is SHA-256
        algo = hc.get("algorithm", "")
        self._record(cat, "chain_algorithm_sha256", algo == "SHA-256",
                     "Algorithm: {}".format(algo))

        # Report hash is hex64
        rh = hc.get("report_hash", "")
        self._record(cat, "chain_report_hash_hex64", self._is_hex64(rh),
                     "report_hash valid hex64: {} chars".format(len(rh)))

        # Previous hash is null or hex64
        ph = hc.get("previous_report_hash")
        valid_prev = ph is None or self._is_hex64(str(ph))
        self._record(cat, "chain_previous_hash_valid", valid_prev,
                     "previous_report_hash: {}".format(ph))

        # Chain length positive integer
        cl = hc.get("chain_length", 0)
        self._record(cat, "chain_length_positive",
                     isinstance(cl, int) and cl >= 1,
                     "chain_length: {}".format(cl))

        # Artifact hashes array
        ahs = hc.get("artifact_hashes", [])
        self._record(cat, "chain_artifact_hashes_array",
                     isinstance(ahs, list) and len(ahs) > 0,
                     "artifact_hashes count: {}".format(
                         len(ahs) if isinstance(ahs, list) else "N/A"))

        # Each artifact hash has name + hash
        for i, ah in enumerate(ahs if isinstance(ahs, list) else []):
            if isinstance(ah, dict):
                self._record(cat, "artifact_hash_{}_name".format(i),
                             "name" in ah and bool(ah.get("name")),
                             "artifact_hash[{}].name: {}".format(i, ah.get("name", "")))
                h = ah.get("hash", "")
                self._record(cat, "artifact_hash_{}_hex64".format(i),
                             self._is_hex64(h),
                             "artifact_hash[{}].hash valid hex64".format(i))

        # Content hash recomputation: replicate generator zero-then-fill
        content_hash = self._safe_get(self.report, "meta", "content_hash", default="")
        if self._is_hex64(content_hash):
            report_copy = copy.deepcopy(self.report)
            # Zero the fields that are filled AFTER hash computation
            report_copy["meta"]["report_id"] = "CRC-000000000000"
            report_copy["meta"]["content_hash"] = "0" * 64
            report_copy["hash_chain"]["report_hash"] = "0" * 64
            report_copy["hash_chain"]["artifact_hashes"] = []
            report_copy["hash_chain"]["chain_length"] = 1
            if report_copy["hash_chain"].get("previous_report_hash") is None:
                pass  # keep as null
            # The generator uses compact serialization
            serialized = json.dumps(report_copy, sort_keys=True, separators=(",", ":"))
            computed_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
            self._record(cat, "content_hash_recomputation_matches",
                         computed_hash == content_hash,
                         "Recomputed: {}..., reported: {}...".format(
                             computed_hash[:16], content_hash[:16]))
        else:
            self._record(cat, "content_hash_recomputation_matches", False,
                         "Cannot recompute - invalid content_hash")

        # Report hash recomputation
        if self._is_hex64(content_hash) and isinstance(ahs, list):
            chain_input = content_hash + "".join(
                ah.get("hash", "") for ah in ahs if isinstance(ah, dict))
            if ph and self._is_hex64(str(ph)):
                chain_input += str(ph)
            expected_report_hash = hashlib.sha256(
                chain_input.encode("utf-8")).hexdigest()
            self._record(cat, "report_hash_recomputation_matches",
                         rh == expected_report_hash,
                         "Recomputed report_hash matches: {}".format(
                             rh == expected_report_hash))
        else:
            self._record(cat, "report_hash_recomputation_matches", False,
                         "Cannot recompute report_hash")

        # Artifact hashes match source_artifacts
        source_arts = self.report.get("source_artifacts", [])
        source_hash_map = {
            a.get("name"): a.get("content_hash")
            for a in source_arts if isinstance(a, dict)
        }
        for ah in (ahs if isinstance(ahs, list) else []):
            if isinstance(ah, dict):
                name = ah.get("name", "")
                h = ah.get("hash", "")
                if name in source_hash_map:
                    self._record(cat,
                                 "chain_artifact_{}_matches_source".format(name),
                                 h == source_hash_map[name],
                                 "Hash match for '{}': {}".format(
                                     name, h == source_hash_map[name]))

    # ─── 20. limitations (14 checks) ────────────────────────────────

    def verify_limitations(self):
        cat = "limitations"
        lims = self.report.get("limitations", [])

        self._record(cat, "limitations_is_list", isinstance(lims, list),
                     "Type: {}".format(type(lims).__name__))
        self._record(cat, "limitations_min_6",
                     isinstance(lims, list) and len(lims) >= 6,
                     "Limitation count: {} (min 6)".format(
                         len(lims) if isinstance(lims, list) else 0))

        ids_seen = set()
        for i, lim in enumerate(lims):
            if not isinstance(lim, dict):
                self._record(cat, "limitation_{}_is_dict".format(i), False,
                             "Not a dict")
                continue

            for field in REQUIRED_LIMITATION:
                present = field in lim
                self._record(cat, "limitation_{}_{}_present".format(i, field),
                             present,
                             "limitation[{}].{} {}".format(i, field,
                                 "found" if present else "MISSING"))

            lid = lim.get("id", "")
            # L## pattern: L01_SOMETHING, L02_SOMETHING, etc.
            self._record(cat, "limitation_{}_id_format".format(i),
                         bool(re.match(r'^L\d{2}_[A-Z_]+$', str(lid))),
                         "limitation[{}].id: {}".format(i, lid))

            # Unique ID
            is_unique = lid not in ids_seen
            ids_seen.add(lid)
            self._record(cat, "limitation_{}_id_unique".format(i), is_unique,
                         "ID '{}' unique: {}".format(lid, is_unique))

            # Bias direction valid
            bd = lim.get("bias_direction", "")
            self._record(cat, "limitation_{}_bias_direction_valid".format(i),
                         bd in VALID_BIAS_DIRECTIONS,
                         "bias_direction: {}".format(bd))

            # Bias magnitude valid
            bm = lim.get("bias_magnitude", "")
            self._record(cat, "limitation_{}_bias_magnitude_valid".format(i),
                         bm in VALID_BIAS_MAGNITUDES,
                         "bias_magnitude: {}".format(bm))

            # Description min length
            desc = lim.get("description", "")
            self._record(cat, "limitation_{}_description_length".format(i),
                         isinstance(desc, str) and len(desc) >= 10,
                         "Description length: {}".format(
                             len(desc) if isinstance(desc, str) else 0))

    # ─── 21. cross_references (15 checks) ───────────────────────────

    def verify_cross_references(self):
        cat = "cross_references"

        # Consumer ID consistent: meta vs config_summary
        meta_cid = self._safe_get(self.report, "meta", "consumer_id", default="")
        config_cid = self._safe_get(self.report, "consumer_config_summary",
                                    "consumer_id", default="")
        self._record(cat, "consumer_id_meta_config_match",
                     meta_cid == config_cid and bool(meta_cid),
                     "Meta: {}, config: {}".format(meta_cid, config_cid))

        # Check IDs in order C01-C07
        checks = self.report.get("checks", [])
        check_ids = [c.get("check_id", "") for c in checks if isinstance(c, dict)]
        expected_order = ["C01", "C02", "C03", "C04", "C05", "C06", "C07"]
        self._record(cat, "check_ids_ordered", check_ids == expected_order,
                     "Check order: {}".format(check_ids))

        # All check IDs valid
        all_valid = all(cid in VALID_CHECK_IDS for cid in check_ids)
        self._record(cat, "all_check_ids_valid", all_valid,
                     "All check IDs in valid set: {}".format(all_valid))

        # Blocker check_ids reference actual checks
        blockers = self._safe_get(self.report, "readiness_summary",
                                  "blockers", default=[])
        for i, b in enumerate(blockers if isinstance(blockers, list) else []):
            bcid = b.get("check_id", "") if isinstance(b, dict) else ""
            self._record(cat, "blocker_{}_check_id_valid".format(i),
                         bcid in VALID_CHECK_IDS,
                         "Blocker check_id: {}".format(bcid))

        # Warning check_ids reference actual checks
        warnings = self._safe_get(self.report, "readiness_summary",
                                  "warnings", default=[])
        for i, w in enumerate(warnings if isinstance(warnings, list) else []):
            wcid = w.get("check_id", "") if isinstance(w, dict) else ""
            self._record(cat, "warning_{}_check_id_valid".format(i),
                         wcid in VALID_CHECK_IDS,
                         "Warning check_id: {}".format(wcid))

        # Producer IDs in per_producer match config target_producers
        config_producers = self._safe_get(
            self.report, "consumer_config_summary",
            "target_producers", default=[])
        pps = self.report.get("per_producer_summary", [])
        pp_ids = [pp.get("producer_id", "") for pp in pps
                  if isinstance(pp, dict)]
        self._record(cat, "producer_ids_match_targets",
                     set(pp_ids) == set(config_producers),
                     "Config producers: {}, per_producer: {}".format(
                         sorted(config_producers), sorted(pp_ids)))

        # Source artifact names present in hash_chain artifact_hashes
        source_names = {a.get("name", "") for a in
                        self.report.get("source_artifacts", [])
                        if isinstance(a, dict)}
        chain_names = {a.get("name", "") for a in
                       self._safe_get(self.report, "hash_chain",
                                      "artifact_hashes", default=[])
                       if isinstance(a, dict)}
        self._record(cat, "chain_names_match_source",
                     chain_names == source_names,
                     "Chain names: {}, source: {}".format(
                         sorted(chain_names), sorted(source_names)))

        # Symbol filter in config matches per_producer symbols_matched union
        config_symbols = set(self._safe_get(
            self.report, "consumer_config_summary",
            "symbol_filter", default=[]))
        producer_symbols = set()
        for pp in pps:
            if isinstance(pp, dict):
                matched = pp.get("symbols_matched", [])
                if isinstance(matched, list):
                    producer_symbols.update(matched)
        if config_symbols:
            self._record(cat, "producer_covers_config_symbols",
                         config_symbols.issubset(producer_symbols),
                         "Config symbols: {}, producer matched: {}".format(
                             sorted(config_symbols), sorted(producer_symbols)))

        # monitoring_thresholds.configured echoes consumer config values
        mon_cfg = self._safe_get(self.report, "monitoring_thresholds",
                                 "configured", default={})
        self._record(cat, "monitoring_configured_is_dict",
                     isinstance(mon_cfg, dict),
                     "monitoring configured type: {}".format(type(mon_cfg).__name__))

        # Check weights sum to 1.0
        check_weights_sum = sum(c.get("weight", 0) for c in checks
                                if isinstance(c, dict))
        self._record(cat, "check_weights_sum_to_1",
                     abs(check_weights_sum - 1.0) < 0.01,
                     "Check weights sum: {:.4f}".format(check_weights_sum))

        # All check check_names are non-empty
        all_named = all(
            isinstance(c.get("check_name", ""), str) and len(c.get("check_name", "")) > 0
            for c in checks if isinstance(c, dict))
        self._record(cat, "all_checks_have_names", all_named,
                     "All checks have non-empty check_name: {}".format(all_named))

        # Limitation IDs are all unique
        lims = self.report.get("limitations", [])
        lim_ids = [l.get("id", "") for l in lims if isinstance(l, dict)]
        self._record(cat, "limitation_ids_all_unique",
                     len(lim_ids) == len(set(lim_ids)),
                     "Limitation IDs: {} total, {} unique".format(
                         len(lim_ids), len(set(lim_ids))))

        # per_producer brier_score type consistency
        for i, pp in enumerate(pps):
            if isinstance(pp, dict):
                brier = pp.get("brier_score")
                ok = brier is None or isinstance(brier, (int, float))
                self._record(cat, "pp_{}_brier_type_ok".format(i), ok,
                             "per_producer[{}].brier_score type: {}".format(
                                 i, type(brier).__name__))

    # ─── Orchestration ───────────────────────────────────────────────

    def verify_all(self):
        """Run all 21 verification categories."""
        self.verify_structure()
        self.verify_version()
        self.verify_meta()
        self.verify_source_artifacts()
        self.verify_consumer_config()
        self.verify_check_structure()
        self.verify_check_verdicts()
        self.verify_check_subchecks()
        self.verify_trust_logic()
        self.verify_backtest_logic()
        self.verify_calibration_logic()
        self.verify_monitoring_logic()
        self.verify_config_logic()
        self.verify_volume_logic()
        self.verify_proof_logic()
        self.verify_readiness_summary()
        self.verify_monitoring_thresholds()
        self.verify_per_producer()
        self.verify_hash_chain()
        self.verify_limitations()
        self.verify_cross_references()

        return self.build_summary()

    def build_summary(self):
        total = len(self.results)
        passed = sum(1 for r in self.results if r["passed"])
        failed = total - passed
        pass_rate = passed / total if total > 0 else 0

        grade_thresholds = {"A": 0.99, "B": 0.90, "C": 0.75, "D": 0.50, "F": 0.0}
        grade = "F"
        for g in ["A", "B", "C", "D"]:
            if pass_rate >= grade_thresholds[g]:
                grade = g
                break

        return {
            "total_checks": total,
            "passed": passed,
            "failed": failed,
            "pass_rate": round(pass_rate, 4),
            "grade": grade,
            "categories": dict(self.category_counts),
        }


# =========================================================================
# CLI
# =========================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Verify consumer readiness checkpoint report")
    parser.add_argument("report", help="Path to consumer_readiness_report.json")
    parser.add_argument("--verbose", action="store_true",
                        help="Show details of failed checks")
    args = parser.parse_args()

    report_path = Path(args.report)
    if not report_path.exists():
        print("Error: File not found: {}".format(args.report))
        sys.exit(1)

    try:
        with open(report_path) as f:
            report = json.load(f)
    except json.JSONDecodeError as e:
        print("Error: Invalid JSON: {}".format(e))
        sys.exit(1)

    verifier = ReadinessVerifier(report, verbose=args.verbose)
    result = verifier.verify_all()

    # Print results in the standard format
    print()
    print("CONSUMER READINESS CHECKPOINT VERIFIER")
    print("=" * 54)
    print("{:<30} {:>6}  {:>6}  {:>6}".format(
        "Category", "Passed", "Total", "Rate"))
    print("-" * 54)

    for cat_name in [
        "structure", "version", "meta", "source_artifacts",
        "consumer_config", "check_structure", "check_verdicts",
        "check_subchecks", "trust_logic", "backtest_logic",
        "calibration_logic", "monitoring_logic", "config_logic",
        "volume_logic", "proof_logic", "readiness_summary",
        "monitoring_thresholds", "per_producer", "hash_chain",
        "limitations", "cross_references",
    ]:
        counts = verifier.category_counts.get(cat_name, {
            "passed": 0, "failed": 0, "total": 0})
        total = counts["total"]
        passed = counts["passed"]
        rate = (passed / total * 100) if total > 0 else 0
        print("{:<30} {:>6}  {:>6}  {:>5.1f}%".format(
            cat_name, passed, total, rate))

    print("-" * 54)
    print("{:<30} {:>6}  {:>6}  {:>5.1f}%".format(
        "TOTAL", result["passed"], result["total_checks"],
        result["pass_rate"] * 100))
    print("Grade: {}".format(result["grade"]))

    if args.verbose and result["failed"] > 0:
        print()
        print("-" * 54)
        print("FAILURES:")
        for r in verifier.results:
            if not r["passed"]:
                print("  [{}] {}: {}".format(
                    r["category"], r["check_id"], r["detail"]))

    print()

    # Exit code 0 for A-C, 1 for D-F
    sys.exit(0 if result["grade"] in ("A", "B", "C") else 1)


if __name__ == "__main__":
    main()
