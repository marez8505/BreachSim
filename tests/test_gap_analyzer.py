"""
Tests for the BreachSim Gap Analyzer.
"""

import pytest
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from breachsim.analysis.gap_analyzer import GapAnalyzer


def make_mock_results(missed=5, detected=3, prevented=2, tactic="Initial Access", tactic_id="TA0001"):
    """Helper to create mock simulation results."""
    results = []
    for i in range(missed):
        results.append({
            "attack_id": f"BSIM-MISS-{i:03d}",
            "attack_name": f"Missed Attack {i}",
            "tactic": tactic,
            "tactic_id": tactic_id,
            "result": "MISSED",
            "severity": "high" if i < 2 else "medium",
            "attack_vector": "email",
            "kill_chain_phase": "delivery",
            "prevention_probability": 0.05,
            "detection_probability": 0.10,
            "mitre_technique": f"T1566.00{i}",
        })
    for i in range(detected):
        results.append({
            "attack_id": f"BSIM-DET-{i:03d}",
            "attack_name": f"Detected Attack {i}",
            "tactic": tactic,
            "tactic_id": tactic_id,
            "result": "DETECTED",
            "severity": "medium",
            "attack_vector": "endpoint",
            "kill_chain_phase": "exploitation",
            "prevention_probability": 0.1,
            "detection_probability": 0.85,
            "mitre_technique": f"T1059.00{i}",
        })
    for i in range(prevented):
        results.append({
            "attack_id": f"BSIM-PREV-{i:03d}",
            "attack_name": f"Prevented Attack {i}",
            "tactic": tactic,
            "tactic_id": tactic_id,
            "result": "PREVENTED",
            "severity": "low",
            "attack_vector": "network",
            "kill_chain_phase": "lateral_movement",
            "prevention_probability": 0.90,
            "detection_probability": 0.0,
            "mitre_technique": f"T1021.00{i}",
        })

    return {"results": results, "profile": {"name": "Test Profile", "profile_id": "TEST"}}


@pytest.fixture
def analyzer():
    return GapAnalyzer()


@pytest.fixture
def mock_results():
    return make_mock_results(missed=5, detected=3, prevented=2)


class TestGapAnalyzer:

    def test_correct_gap_count(self, analyzer, mock_results):
        analysis = analyzer.analyze(mock_results)
        assert analysis["total_gaps"] == 5

    def test_total_attacks_count(self, analyzer, mock_results):
        analysis = analyzer.analyze(mock_results)
        assert analysis["total_attacks"] == 10  # 5 missed + 3 detected + 2 prevented

    def test_gap_percentage_calculation(self, analyzer, mock_results):
        analysis = analyzer.analyze(mock_results)
        assert analysis["gap_percentage"] == 50.0

    def test_zero_gaps_when_all_prevented(self, analyzer):
        results = make_mock_results(missed=0, detected=0, prevented=5)
        analysis = analyzer.analyze(results)
        assert analysis["total_gaps"] == 0
        assert analysis["gap_percentage"] == 0.0

    def test_by_severity_counts(self, analyzer, mock_results):
        analysis = analyzer.analyze(mock_results)
        by_sev = analysis["by_severity"]
        assert "high" in by_sev
        assert by_sev["high"] == 2  # First 2 missed are high

    def test_by_tactic_populated(self, analyzer, mock_results):
        analysis = analyzer.analyze(mock_results)
        by_tactic = analysis["by_tactic"]
        assert "Initial Access" in by_tactic
        assert by_tactic["Initial Access"]["gaps"] == 5

    def test_high_risk_gaps_only_critical_high(self, analyzer, mock_results):
        analysis = analyzer.analyze(mock_results)
        for gap in analysis["high_risk_gaps"]:
            assert gap["severity"] in ("critical", "high")

    def test_prioritized_gaps_sorted_by_score(self, analyzer, mock_results):
        analysis = analyzer.analyze(mock_results)
        prioritized = analysis["prioritized_gaps"]
        scores = [g["priority_score"] for g in prioritized]
        assert scores == sorted(scores, reverse=True)

    def test_top_n_gaps_returns_correct_number(self, analyzer, mock_results):
        analysis = analyzer.analyze(mock_results)
        top3 = analyzer.top_n_gaps(analysis, n=3)
        assert len(top3) == 3

    def test_all_gaps_are_missed(self, analyzer, mock_results):
        analysis = analyzer.analyze(mock_results)
        # All gaps in all_gaps should be from MISSED results
        assert len(analysis["all_gaps"]) == 5

    def test_mixed_tactics_breakdown(self, analyzer):
        results = make_mock_results(missed=3, detected=2, prevented=1, tactic="Initial Access", tactic_id="TA0001")
        results2 = make_mock_results(missed=2, detected=1, prevented=2, tactic="Execution", tactic_id="TA0002")
        combined = {"results": results["results"] + results2["results"], "profile": results["profile"]}
        analysis = analyzer.analyze(combined)
        assert "Initial Access" in analysis["by_tactic"]
        assert "Execution" in analysis["by_tactic"]
        assert analysis["total_gaps"] == 5
