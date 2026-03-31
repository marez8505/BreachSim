"""
Tests for the BreachSim Simulation Engine.
"""

import pytest
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from breachsim.engine.simulation_engine import SimulationEngine
from breachsim.library.threat_library import ThreatLibrary
from breachsim.controls.control_profile import ControlProfile


@pytest.fixture
def library():
    return ThreatLibrary()


@pytest.fixture
def advanced_profile():
    return ControlProfile.from_name("enterprise_advanced")


@pytest.fixture
def basic_profile():
    return ControlProfile.from_name("enterprise_basic")


@pytest.fixture
def minimal_profile():
    return ControlProfile.from_name("smb_minimal")


@pytest.fixture
def engine(library):
    return SimulationEngine(library=library, seed=42)


class TestSimulationEngine:

    def test_run_simulation_returns_expected_keys(self, engine, advanced_profile):
        results = engine.run_simulation(advanced_profile)
        assert "simulation_id" in results
        assert "profile" in results
        assert "summary" in results
        assert "results" in results
        assert "tactic_breakdown" in results

    def test_simulation_covers_all_loaded_attacks(self, engine, library, advanced_profile):
        results = engine.run_simulation(advanced_profile)
        library_count = library.get_attack_stats()["total_attacks"]
        assert results["summary"]["total_attacks"] == library_count

    def test_prevention_rate_higher_for_advanced_vs_minimal(self, engine, advanced_profile, minimal_profile):
        adv = engine.run_simulation(advanced_profile)
        minimal = engine.run_simulation(minimal_profile)
        assert adv["summary"]["prevention_rate"] >= minimal["summary"]["prevention_rate"]

    def test_summary_counts_sum_correctly(self, engine, advanced_profile):
        results = engine.run_simulation(advanced_profile)
        s = results["summary"]
        assert s["prevented"] + s["detected"] + s["missed"] == s["total_attacks"]

    def test_tactic_filter_limits_attacks(self, engine, advanced_profile):
        results = engine.run_simulation(advanced_profile, tactic_filter=["TA0001"])
        assert results["summary"]["total_attacks"] <= 10  # Only initial access attacks

    def test_results_have_required_fields(self, engine, advanced_profile):
        results = engine.run_simulation(advanced_profile)
        for r in results["results"]:
            assert "attack_id" in r
            assert "result" in r
            assert r["result"] in ("PREVENTED", "DETECTED", "MISSED")
            assert "prevention_probability" in r
            assert "detection_probability" in r

    def test_reproducible_with_seed(self, library, advanced_profile):
        e1 = SimulationEngine(library=library, seed=42)
        e2 = SimulationEngine(library=library, seed=42)
        r1 = e1.run_simulation(advanced_profile)
        r2 = e2.run_simulation(advanced_profile)
        assert r1["summary"]["prevented"] == r2["summary"]["prevented"]
        assert r1["summary"]["missed"] == r2["summary"]["missed"]

    def test_save_and_load_results(self, engine, advanced_profile, tmp_path):
        results = engine.run_simulation(advanced_profile)
        out_file = str(tmp_path / "test_sim.json")
        engine.save_results(results, out_file)
        loaded = SimulationEngine.load_results(out_file)
        assert loaded["simulation_id"] == results["simulation_id"]
        assert loaded["summary"]["total_attacks"] == results["summary"]["total_attacks"]

    def test_advanced_has_higher_coverage_than_basic(self, engine, advanced_profile, basic_profile):
        adv = engine.run_simulation(advanced_profile)
        basic = engine.run_simulation(basic_profile)
        assert adv["summary"]["coverage_rate"] >= basic["summary"]["coverage_rate"]

    def test_all_tactics_represented_in_results(self, engine, advanced_profile):
        results = engine.run_simulation(advanced_profile)
        tactics_in_results = set(r.get("tactic_id") for r in results["results"])
        expected_tactics = {"TA0001", "TA0002", "TA0003", "TA0004", "TA0005",
                           "TA0006", "TA0007", "TA0008", "TA0009", "TA0010",
                           "TA0011", "TA0040"}
        assert expected_tactics.issubset(tactics_in_results)
