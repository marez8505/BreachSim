"""
BreachSim Scenario Runner
Runs multi-step attack scenarios (kill chains) with realistic stage-gate logic.
If an early stage is blocked, the later stages do not execute.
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


class ScenarioRunner:
    """
    Runs a multi-stage attack scenario against a control profile.
    Enforces kill chain logic: a blocked stage stops the scenario.
    """

    def __init__(
        self,
        library: Optional[ThreatLibrary] = None,
        seed: Optional[int] = None,
    ):
        self.library = library or ThreatLibrary()
        self.evaluator = ControlEvaluator(seed=seed)

    def run_scenario(
        self,
        scenario_name: str,
        profile: ControlProfile,
        verbose: bool = False,
    ) -> Dict:
        """
        Run a named scenario against the given control profile.

        Args:
            scenario_name: Scenario identifier (e.g., 'ransomware_campaign').
            profile: Security control profile.
            verbose: Print stage-by-stage progress.

        Returns:
            Scenario run result dict.
        """
        scenario = self.library.load_scenario(scenario_name)
        if scenario is None:
            raise ValueError(f"Scenario '{scenario_name}' not found.")

        return self._execute_scenario(scenario, profile, verbose)

    def _execute_scenario(
        self,
        scenario: Dict,
        profile: ControlProfile,
        verbose: bool,
    ) -> Dict:
        """Execute the kill chain stages in order."""
        stages = scenario.get("kill_chain_stages", [])
        stage_results = []
        scenario_stopped = False
        stop_stage = None
        stop_reason = None

        for stage in stages:
            attack_id = stage.get("attack_id")
            stage_num = stage.get("stage")
            stage_label = stage.get("stage_label", f"Stage {stage_num}")

            if scenario_stopped:
                # Mark all remaining stages as skipped
                stage_results.append({
                    "stage": stage_num,
                    "stage_label": stage_label,
                    "attack_id": attack_id,
                    "phase": stage.get("phase"),
                    "result": "SKIPPED",
                    "skipped": True,
                    "reason": f"Scenario stopped at stage {stop_stage}: {stop_reason}",
                })
                continue

            attack = self.library.get_attack_by_id(attack_id)
            if attack is None:
                if verbose:
                    print(f"  [WARN] Attack {attack_id} not found in library — skipping stage {stage_num}")
                continue

            if verbose:
                print(f"  Stage {stage_num}: {stage_label} [{attack_id}]")

            eval_result = self.evaluator.evaluate(
                attack=attack,
                profile_controls=profile.controls,
                verbose=verbose,
            )

            stage_result = {
                "stage": stage_num,
                "stage_label": stage_label,
                "attack_id": attack_id,
                "attack_name": attack.get("name"),
                "phase": stage.get("phase"),
                "description": stage.get("description"),
                "mitre_technique": attack.get("mitre_technique"),
                "result": eval_result["result"],
                "prevented": eval_result["prevented"],
                "detected": eval_result["detected"],
                "missed": eval_result["missed"],
                "prevention_probability": eval_result["prevention_probability"],
                "detection_probability": eval_result["detection_probability"],
                "severity": attack.get("severity"),
                "stop_condition": stage.get("stop_condition"),
                "success_condition": stage.get("success_condition"),
                "skipped": False,
            }

            # Kill chain logic: if this stage is prevented OR detected, stop the scenario
            if eval_result["result"] in (PREVENTED, DETECTED):
                scenario_stopped = True
                stop_stage = stage_num
                stop_reason = (
                    f"Attack {attack_id} was {eval_result['result']} "
                    f"(P={eval_result['prevention_probability']:.1%}, "
                    f"D={eval_result['detection_probability']:.1%})"
                )
                if verbose:
                    print(f"    ↳ {eval_result['result']} — scenario chain broken at stage {stage_num}")
            else:
                if verbose:
                    print(f"    ↳ MISSED — attack succeeded, continuing to next stage")

            stage_results.append(stage_result)

        # Determine overall scenario outcome
        completed_stages = [s for s in stage_results if not s.get("skipped")]
        missed_stages = [s for s in completed_stages if s["result"] == MISSED]
        all_missed = len(missed_stages) == len(completed_stages)

        if all_missed and len(completed_stages) == len(stages):
            outcome = "FULLY_COMPROMISED"
        elif scenario_stopped:
            outcome = "BLOCKED"
        else:
            outcome = "PARTIAL_COMPROMISE"

        return {
            "scenario_id": scenario.get("scenario_id"),
            "scenario_name": scenario.get("name"),
            "threat_actor": scenario.get("threat_actor"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "profile": {
                "name": profile.name,
                "profile_id": profile.profile_id,
            },
            "outcome": outcome,
            "stages_total": len(stages),
            "stages_executed": len(completed_stages),
            "stages_blocked": len([s for s in completed_stages if s["result"] == PREVENTED]),
            "stages_detected": len([s for s in completed_stages if s["result"] == DETECTED]),
            "stages_missed": len(missed_stages),
            "stages_skipped": len([s for s in stage_results if s.get("skipped")]),
            "stopped_at_stage": stop_stage,
            "stop_reason": stop_reason,
            "kill_chain_broken": scenario_stopped,
            "estimated_business_impact": scenario.get("estimated_business_impact", {}),
            "mitre_tactics_covered": scenario.get("mitre_tactics_covered", []),
            "stage_results": stage_results,
        }
