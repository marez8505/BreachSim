"""
Tests for the BreachSim Control Evaluator.
"""

import pytest
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from breachsim.engine.control_evaluator import ControlEvaluator, PREVENTED, DETECTED, MISSED


@pytest.fixture
def evaluator():
    return ControlEvaluator(seed=42)


SAMPLE_ATTACK_WITH_CONTROLS = {
    "id": "BSIM-TEST-001",
    "name": "Test Attack",
    "mitre_technique": "T1566.001",
    "mitre_technique_name": "Phishing: Spearphishing Attachment",
    "_tactic": "Initial Access",
    "_tactic_id": "TA0001",
    "severity": "high",
    "attack_vector": "email",
    "kill_chain_phase": "delivery",
    "prevention_controls": {
        "email_gateway": {"capability": "attachment_sandbox", "effectiveness": 85},
        "endpoint_av": {"capability": "macro_blocking", "effectiveness": 70},
    },
    "detection_controls": {
        "siem": {"rule": "Office app spawning powershell", "effectiveness": 75},
        "edr": {"rule": "Suspicious Office child process", "effectiveness": 90},
    },
}

FULL_CONTROLS_WITH_ALL = {
    "email_gateway": {
        "vendor": "Proofpoint",
        "capabilities": ["attachment_sandbox", "url_rewriting", "impersonation_detection", "dmarc_enforcement"],
        "effectiveness_modifier": 0.90,
    },
    "endpoint_av": {
        "vendor": "CrowdStrike",
        "capabilities": ["macro_blocking", "behavior_blocking", "ml_detection"],
        "effectiveness_modifier": 0.95,
    },
    "siem": {
        "vendor": "Splunk",
        "capabilities": ["log_collection", "correlation_rules"],
        "custom_rules": 150,
        "log_sources_configured": 25,
        "effectiveness_modifier": 0.90,
    },
    "edr": {
        "vendor": "CrowdStrike",
        "capabilities": ["process_monitoring", "behavioral_detection"],
        "effectiveness_modifier": 0.95,
    },
}

EMPTY_CONTROLS = {}

NO_EMAIL_CONTROLS = {
    "siem": {
        "vendor": "Splunk",
        "capabilities": ["log_collection", "correlation_rules"],
        "custom_rules": 50,
        "log_sources_configured": 10,
        "effectiveness_modifier": 0.75,
    },
}


class TestControlEvaluator:

    def test_full_controls_produce_valid_result(self, evaluator):
        result = evaluator.evaluate(SAMPLE_ATTACK_WITH_CONTROLS, FULL_CONTROLS_WITH_ALL)
        assert result["result"] in (PREVENTED, DETECTED, MISSED)

    def test_empty_controls_produces_missed(self, evaluator):
        # With no controls, attack should almost always be missed
        results = []
        for seed in range(20):
            ev = ControlEvaluator(seed=seed)
            r = ev.evaluate(SAMPLE_ATTACK_WITH_CONTROLS, EMPTY_CONTROLS)
            results.append(r["result"])
        # All should be MISSED with no controls
        assert all(r == MISSED for r in results)

    def test_prevention_probability_zero_with_no_controls(self, evaluator):
        result = evaluator.evaluate(SAMPLE_ATTACK_WITH_CONTROLS, EMPTY_CONTROLS)
        assert result["prevention_probability"] == 0.0

    def test_prevention_probability_nonzero_with_matching_controls(self, evaluator):
        result = evaluator.evaluate(SAMPLE_ATTACK_WITH_CONTROLS, FULL_CONTROLS_WITH_ALL)
        assert result["prevention_probability"] > 0.0

    def test_probabilities_are_bounded(self, evaluator):
        result = evaluator.evaluate(SAMPLE_ATTACK_WITH_CONTROLS, FULL_CONTROLS_WITH_ALL)
        assert 0.0 <= result["prevention_probability"] <= 1.0
        assert 0.0 <= result["detection_probability"] <= 1.0

    def test_result_has_required_fields(self, evaluator):
        result = evaluator.evaluate(SAMPLE_ATTACK_WITH_CONTROLS, FULL_CONTROLS_WITH_ALL)
        required = ["attack_id", "attack_name", "result", "prevention_probability",
                    "detection_probability", "severity", "tactic"]
        for field in required:
            assert field in result, f"Missing field: {field}"

    def test_missing_capability_reduces_effectiveness(self, evaluator):
        # Controls present but required capability not enabled
        controls_no_capability = {
            "email_gateway": {
                "vendor": "Proofpoint",
                "capabilities": ["url_rewriting"],  # missing attachment_sandbox
                "effectiveness_modifier": 0.90,
            }
        }
        result = evaluator.evaluate(SAMPLE_ATTACK_WITH_CONTROLS, controls_no_capability)
        # Without the required capability, email_gateway shouldn't contribute to prevention
        assert result["prevention_probability"] < 0.5

    def test_result_symbol_mapping(self):
        assert ControlEvaluator.result_symbol(PREVENTED) == "●"
        assert ControlEvaluator.result_symbol(DETECTED) == "◐"
        assert ControlEvaluator.result_symbol(MISSED) == "✗"

    def test_attack_without_detection_controls_cannot_be_detected(self, evaluator):
        attack_no_det = dict(SAMPLE_ATTACK_WITH_CONTROLS)
        attack_no_det["detection_controls"] = {}
        attack_no_det["prevention_controls"] = {}  # also no prevention
        result = evaluator.evaluate(attack_no_det, FULL_CONTROLS_WITH_ALL)
        assert result["result"] == MISSED

    def test_severity_weight_in_result(self, evaluator):
        for sev, expected_weight in [("critical", 4), ("high", 3), ("medium", 2), ("low", 1)]:
            attack = dict(SAMPLE_ATTACK_WITH_CONTROLS)
            attack["severity"] = sev
            result = evaluator.evaluate(attack, EMPTY_CONTROLS)
            assert result["severity_weight"] == expected_weight
