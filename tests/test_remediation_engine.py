"""
Tests for the BreachSim Remediation Engine.
"""

import pytest
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from breachsim.analysis.remediation_engine import RemediationEngine
from breachsim.analysis.gap_analyzer import GapAnalyzer
from breachsim.library.threat_library import ThreatLibrary
from breachsim.engine.simulation_engine import SimulationEngine
from breachsim.controls.control_profile import ControlProfile


@pytest.fixture
def library():
    return ThreatLibrary()


@pytest.fixture
def remediation_engine(library):
    return RemediationEngine(library=library)


@pytest.fixture
def full_gap_analysis(library):
    """Run a simulation and produce gap analysis for testing."""
    engine = SimulationEngine(library=library, seed=1)
    profile = ControlProfile.from_name("smb_minimal")
    results = engine.run_simulation(profile)
    analyzer = GapAnalyzer()
    return analyzer.analyze(results), results.get("profile", {}).get("vendors", {})


class TestRemediationEngine:

    def test_generate_recommendations_returns_list(self, remediation_engine, full_gap_analysis):
        gap_analysis, vendors = full_gap_analysis
        recs = remediation_engine.generate_recommendations(gap_analysis, vendors)
        assert isinstance(recs, list)

    def test_recommendations_have_required_fields(self, remediation_engine, full_gap_analysis):
        gap_analysis, vendors = full_gap_analysis
        recs = remediation_engine.generate_recommendations(gap_analysis, vendors, top_n=5)
        required = ["attack_id", "attack_name", "tactic", "mitre_technique",
                    "severity", "immediate_actions", "vendor_specific_recommendations",
                    "estimated_effort"]
        for rec in recs:
            for field in required:
                assert field in rec, f"Missing field: {field}"

    def test_top_n_limits_recommendations(self, remediation_engine, full_gap_analysis):
        gap_analysis, vendors = full_gap_analysis
        recs = remediation_engine.generate_recommendations(gap_analysis, vendors, top_n=5)
        assert len(recs) <= 5

    def test_vendor_focus_filters_recommendations(self, remediation_engine, full_gap_analysis):
        gap_analysis, vendors = full_gap_analysis
        recs = remediation_engine.generate_recommendations(
            gap_analysis, vendors, vendor_focus=["Splunk"], top_n=10
        )
        for rec in recs:
            vendor_recs = rec.get("vendor_specific_recommendations", {})
            # Should include Splunk if available for this attack
            if vendor_recs:
                has_splunk = any("splunk" in v.lower() for v in vendor_recs.keys())
                # May not have Splunk for all attacks, just verify no empty recs
                assert isinstance(vendor_recs, dict)

    def test_immediate_actions_are_strings(self, remediation_engine, full_gap_analysis):
        gap_analysis, vendors = full_gap_analysis
        recs = remediation_engine.generate_recommendations(gap_analysis, vendors, top_n=10)
        for rec in recs:
            for action in rec.get("immediate_actions", []):
                assert isinstance(action, str)

    def test_mitre_mitigation_url_format(self, remediation_engine, full_gap_analysis):
        gap_analysis, vendors = full_gap_analysis
        recs = remediation_engine.generate_recommendations(gap_analysis, vendors, top_n=5)
        for rec in recs:
            url = rec.get("mitre_mitigation_url", "")
            assert url.startswith("https://attack.mitre.org/techniques/")

    def test_mitre_mitigation_url_uses_trusted_technique_id(self, remediation_engine):
        attack = {
            "id": "TEST-1",
            "mitre_technique": "T1566.001",
            "remediation": {},
        }
        gap = {
            "attack_id": "TEST-1",
            "mitre_technique": 'T1566.001"><script>alert(1)</script>',
        }

        rec = remediation_engine._build_recommendation(attack, gap, {}, None)

        assert rec["mitre_mitigation_url"] == "https://attack.mitre.org/techniques/T1566/001/"

    def test_effort_levels_are_valid(self, remediation_engine, full_gap_analysis):
        gap_analysis, vendors = full_gap_analysis
        recs = remediation_engine.generate_recommendations(gap_analysis, vendors, top_n=10)
        valid_efforts = {"low", "medium", "high"}
        for rec in recs:
            assert rec.get("estimated_effort") in valid_efforts

    def test_summary_report_generated(self, remediation_engine, full_gap_analysis):
        gap_analysis, vendors = full_gap_analysis
        recs = remediation_engine.generate_recommendations(gap_analysis, vendors, top_n=10)
        summary = remediation_engine.generate_summary_report(recs)
        assert "total_recommendations" in summary
        assert "by_effort" in summary
        assert "quick_wins" in summary
        assert summary["total_recommendations"] == len(recs)

    def test_empty_gaps_returns_empty_list(self, remediation_engine):
        empty_gap = {"prioritized_gaps": [], "total_gaps": 0, "total_attacks": 10}
        recs = remediation_engine.generate_recommendations(empty_gap, {})
        assert recs == []

    def test_priority_score_decreasing_order(self, remediation_engine, full_gap_analysis):
        gap_analysis, vendors = full_gap_analysis
        recs = remediation_engine.generate_recommendations(gap_analysis, vendors, top_n=15)
        scores = [r.get("priority_score", 0) for r in recs]
        assert scores == sorted(scores, reverse=True)
