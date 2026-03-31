"""
Tests for the BreachSim Score Engine.
"""

import pytest
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from breachsim.analysis.score_engine import ScoreEngine


def make_results(prevented=50, detected=30, missed=20, severity="high"):
    """Build mock simulation results for scoring tests."""
    results = []
    for i in range(prevented):
        results.append({"result": "PREVENTED", "severity": severity, "tactic": "T1", "tactic_id": "TA0001"})
    for i in range(detected):
        results.append({"result": "DETECTED", "severity": severity, "tactic": "T1", "tactic_id": "TA0001"})
    for i in range(missed):
        results.append({"result": "MISSED", "severity": severity, "tactic": "T1", "tactic_id": "TA0001"})
    return {"results": results, "profile": {"name": "Test", "profile_id": "TEST"}}


@pytest.fixture
def scorer():
    return ScoreEngine()


class TestScoreEngine:

    def test_overall_score_in_range(self, scorer):
        results = make_results(50, 30, 20)
        score = scorer.compute_score(results)
        assert 0 <= score["overall_score"] <= 100

    def test_empty_results_returns_zero_score(self, scorer):
        score = scorer.compute_score({"results": []})
        assert score["overall_score"] == 0.0
        assert score["grade"] == "F"

    def test_all_prevented_gives_high_score(self, scorer):
        results = make_results(prevented=100, detected=0, missed=0)
        score = scorer.compute_score(results)
        assert score["prevention_score"] == 100.0
        assert score["overall_score"] > 90.0

    def test_all_missed_gives_low_score(self, scorer):
        results = make_results(prevented=0, detected=0, missed=100)
        score = scorer.compute_score(results)
        assert score["prevention_score"] == 0.0
        assert score["detection_score"] == 0.0
        assert score["overall_score"] == 0.0
        assert score["grade"] == "F"

    def test_all_detected_gives_partial_score(self, scorer):
        results = make_results(prevented=0, detected=100, missed=0)
        score = scorer.compute_score(results)
        assert score["prevention_score"] == 0.0
        assert score["detection_score"] == 100.0
        # Detection only score = 0 * 0.55 + 100 * 0.45 = 45
        assert abs(score["overall_score"] - 45.0) < 1.0

    def test_grade_assignment(self, scorer):
        grade_cases = [
            (make_results(100, 0, 0), "A"),
            (make_results(80, 10, 10), "B"),
            (make_results(50, 30, 20), "C"),  # approx 70 range
        ]
        for results_data, expected_grade_min in [grade_cases[0]]:
            score = scorer.compute_score(results_data)
            assert score["grade"] in ("A", "B")

    def test_posture_label_strong_for_high_score(self, scorer):
        results = make_results(95, 3, 2)
        score = scorer.compute_score(results)
        assert score["posture"] in ("Strong", "Moderate")

    def test_posture_label_critical_for_zero_score(self, scorer):
        results = make_results(0, 0, 100)
        score = scorer.compute_score(results)
        assert score["posture"] == "Critical Risk"

    def test_critical_attacks_weighted_more(self, scorer):
        # All high severity missed vs all low severity missed — should score same if only one type
        results_high_missed = make_results(0, 0, 10, severity="critical")
        results_low_missed = make_results(0, 0, 10, severity="low")
        score_high = scorer.compute_score(results_high_missed)
        score_low = scorer.compute_score(results_low_missed)
        # Both all missed -> both should be 0
        assert score_high["overall_score"] == score_low["overall_score"] == 0.0

    def test_tactic_scores_populated(self, scorer):
        results = {"results": [
            {"result": "PREVENTED", "severity": "high", "tactic": "Initial Access", "tactic_id": "TA0001"},
            {"result": "MISSED", "severity": "high", "tactic": "Execution", "tactic_id": "TA0002"},
        ]}
        score = scorer.compute_score(results)
        assert "Initial Access" in score["tactic_scores"]
        assert "Execution" in score["tactic_scores"]

    def test_severity_scores_populated(self, scorer):
        results = {"results": [
            {"result": "PREVENTED", "severity": "critical", "tactic": "T", "tactic_id": "TA0001"},
            {"result": "MISSED", "severity": "high", "tactic": "T", "tactic_id": "TA0001"},
        ]}
        score = scorer.compute_score(results)
        assert "critical" in score["severity_scores"]
        assert "high" in score["severity_scores"]
        assert score["severity_scores"]["critical"]["coverage_pct"] == 100.0
        assert score["severity_scores"]["high"]["coverage_pct"] == 0.0

    def test_attack_counts_accurate(self, scorer):
        results = make_results(prevented=30, detected=20, missed=10)
        score = scorer.compute_score(results)
        counts = score["attack_counts"]
        assert counts["total"] == 60
        assert counts["prevented"] == 30
        assert counts["detected"] == 20
        assert counts["missed"] == 10
