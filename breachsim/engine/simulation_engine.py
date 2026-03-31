"""
BreachSim Simulation Engine
Orchestrates running all attack simulations against a security control profile.
Collects results and computes aggregate metrics.
"""

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Any

from breachsim.library.threat_library import ThreatLibrary
from breachsim.controls.control_profile import ControlProfile
from breachsim.engine.control_evaluator import ControlEvaluator, PREVENTED, DETECTED, MISSED


class SimulationEngine:
    """
    Main simulation orchestrator. Runs attacks from the threat library against
    a control profile and collects all results into a structured output.
    """

    def __init__(
        self,
        library: Optional[ThreatLibrary] = None,
        seed: Optional[int] = None,
    ):
        self.library = library or ThreatLibrary()
        self.evaluator = ControlEvaluator(seed=seed)

    def run_simulation(
        self,
        profile: ControlProfile,
        tactic_filter: Optional[List[str]] = None,
        severity_filter: Optional[List[str]] = None,
        verbose: bool = False,
    ) -> Dict:
        """
        Run a full simulation of all (or filtered) attacks against the given profile.

        Args:
            profile: Security control profile to test against.
            tactic_filter: Optional list of MITRE tactic IDs to limit simulation.
            severity_filter: Optional list of severities to include.
            verbose: Print progress as attacks are evaluated.

        Returns:
            Complete simulation results dict.
        """
        attacks = self.library.get_all_attacks()

        if tactic_filter:
            attacks = [a for a in attacks if a.get("_tactic_id") in tactic_filter]

        if severity_filter:
            severity_filter_lower = [s.lower() for s in severity_filter]
            attacks = [a for a in attacks if a.get("severity", "").lower() in severity_filter_lower]

        results = []
        for attack in attacks:
            if verbose:
                print(f"  Testing: {attack['id']} — {attack['name']}")
            result = self.evaluator.evaluate(
                attack=attack,
                profile_controls=profile.controls,
                verbose=verbose,
            )
            results.append(result)

        return self._build_simulation_output(profile, results)

    def _build_simulation_output(
        self, profile: ControlProfile, results: List[Dict]
    ) -> Dict:
        """Compute aggregate metrics and assemble final output document."""
        total = len(results)
        prevented = [r for r in results if r["result"] == PREVENTED]
        detected = [r for r in results if r["result"] == DETECTED]
        missed = [r for r in results if r["result"] == MISSED]

        # Per-tactic breakdown
        tactic_breakdown: Dict[str, Dict] = {}
        for r in results:
            tactic = r.get("tactic", "Unknown")
            if tactic not in tactic_breakdown:
                tactic_breakdown[tactic] = {
                    "tactic_id": r.get("tactic_id", ""),
                    "total": 0,
                    "prevented": 0,
                    "detected": 0,
                    "missed": 0,
                }
            tactic_breakdown[tactic]["total"] += 1
            tactic_breakdown[tactic][r["result"].lower()] += 1

        # Severity breakdown
        severity_breakdown: Dict[str, Dict] = {}
        for r in results:
            sev = r.get("severity", "medium")
            if sev not in severity_breakdown:
                severity_breakdown[sev] = {"total": 0, "prevented": 0, "detected": 0, "missed": 0}
            severity_breakdown[sev]["total"] += 1
            severity_breakdown[sev][r["result"].lower()] += 1

        return {
            "simulation_id": f"BSIM-{int(time.time())}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "profile": {
                "name": profile.name,
                "profile_id": profile.profile_id,
                "description": profile.description,
                "deployed_controls": profile.get_deployed_controls(),
                "vendors": profile.get_all_vendors(),
            },
            "summary": {
                "total_attacks": total,
                "prevented": len(prevented),
                "detected": len(detected),
                "missed": len(missed),
                "prevention_rate": round(len(prevented) / total, 4) if total else 0,
                "detection_rate": round(len(detected) / max(len(detected) + len(missed), 1), 4),
                "coverage_rate": round((len(prevented) + len(detected)) / total, 4) if total else 0,
            },
            "tactic_breakdown": tactic_breakdown,
            "severity_breakdown": severity_breakdown,
            "results": results,
        }

    def save_results(self, simulation_output: Dict, output_path: str) -> str:
        """Save simulation results to a JSON file. Returns the file path."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(simulation_output, f, indent=2)
        return str(path)

    @staticmethod
    def load_results(results_path: str) -> Dict:
        """Load a previously saved simulation results file."""
        with open(results_path, "r", encoding="utf-8") as f:
            return json.load(f)
