"""
BreachSim Control Evaluator
Evaluates whether a deployed security control would prevent or detect a given attack.
Uses a probability-based model incorporating base effectiveness, vendor modifier,
and feature/capability availability.
"""

import random
from typing import Dict, Optional, Tuple


# Simulation result constants
PREVENTED = "PREVENTED"
DETECTED = "DETECTED"
MISSED = "MISSED"

# Severity-to-weight mapping for scoring
SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class ControlEvaluator:
    """
    Core evaluation logic: for each attack, determines if the configured controls
    would prevent it, detect it, or miss it entirely.
    """

    def __init__(self, seed: Optional[int] = None):
        """
        Args:
            seed: Optional RNG seed for reproducible simulations.
        """
        self._rng = random.Random(seed)

    def evaluate(
        self,
        attack: Dict,
        profile_controls: Dict,
        verbose: bool = False,
    ) -> Dict:
        """
        Evaluate a single attack against a set of control configurations.

        Args:
            attack: Attack definition dict from threat library.
            profile_controls: Controls dict from ControlProfile.controls
            verbose: Include per-control debug reasoning.

        Returns:
            Result dict with keys: result, prevention_probability,
            detection_probability, evidence, attack_id, attack_name.
        """
        prevention_prob = self._compute_prevention_probability(attack, profile_controls, verbose)
        prevented = self._rng.random() < prevention_prob

        if prevented:
            return self._build_result(
                attack,
                PREVENTED,
                prevention_probability=prevention_prob,
                detection_probability=0.0,
            )

        detection_prob = self._compute_detection_probability(attack, profile_controls, verbose)
        detected = self._rng.random() < detection_prob

        if detected:
            return self._build_result(
                attack,
                DETECTED,
                prevention_probability=prevention_prob,
                detection_probability=detection_prob,
            )

        return self._build_result(
            attack,
            MISSED,
            prevention_probability=prevention_prob,
            detection_probability=detection_prob,
        )

    def _compute_prevention_probability(
        self, attack: Dict, controls: Dict, verbose: bool = False
    ) -> float:
        """
        Compute the combined probability that any prevention control stops this attack.
        Uses the complement: P(not stopped) = product of (1 - P_i) for each control.
        Final probability = 1 - P(not stopped).
        """
        p_not_stopped = 1.0
        prevention_controls = attack.get("prevention_controls", {})

        for control_type, control_spec in prevention_controls.items():
            if control_spec is None:
                continue
            capability = control_spec.get("capability")
            base_eff = control_spec.get("effectiveness", 0) / 100.0

            if base_eff <= 0 or capability is None:
                continue

            deployed_ctrl = controls.get(control_type)
            if not deployed_ctrl:
                continue

            # Check if required capability is enabled/deployed
            enabled_caps = deployed_ctrl.get("enabled_features") or deployed_ctrl.get("capabilities") or []
            if capability not in enabled_caps:
                continue

            vendor_mod = float(deployed_ctrl.get("effectiveness_modifier", 0.5))
            effective_prob = min(base_eff * vendor_mod * 1.05, 0.98)  # cap at 98%
            p_not_stopped *= 1.0 - effective_prob

        return round(1.0 - p_not_stopped, 4)

    def _compute_detection_probability(
        self, attack: Dict, controls: Dict, verbose: bool = False
    ) -> float:
        """
        Compute the combined probability that any detection control catches this attack
        (given it was not prevented). Same complement-product formula.
        """
        p_not_detected = 1.0
        detection_controls = attack.get("detection_controls", {})

        for control_type, control_spec in detection_controls.items():
            if control_spec is None:
                continue
            base_eff = control_spec.get("effectiveness", 0) / 100.0
            if base_eff <= 0:
                continue

            deployed_ctrl = controls.get(control_type)
            if not deployed_ctrl:
                continue

            vendor_mod = float(deployed_ctrl.get("effectiveness_modifier", 0.5))
            # SIEM detection is further boosted by number of custom rules / log sources
            siem_boost = 1.0
            if control_type == "siem":
                custom_rules = deployed_ctrl.get("custom_rules", 0)
                log_sources = deployed_ctrl.get("log_sources_configured", 0)
                siem_boost = 1.0 + min(custom_rules / 500, 0.3) + min(log_sources / 50, 0.2)

            effective_prob = min(base_eff * vendor_mod * siem_boost, 0.97)
            p_not_detected *= 1.0 - effective_prob

        return round(1.0 - p_not_detected, 4)

    def _build_result(
        self,
        attack: Dict,
        result: str,
        prevention_probability: float,
        detection_probability: float,
    ) -> Dict:
        """Assemble the result dict."""
        return {
            "attack_id": attack.get("id"),
            "attack_name": attack.get("name"),
            "mitre_technique": attack.get("mitre_technique"),
            "mitre_technique_name": attack.get("mitre_technique_name"),
            "tactic": attack.get("_tactic", attack.get("tactic", "Unknown")),
            "tactic_id": attack.get("_tactic_id", ""),
            "severity": attack.get("severity", "medium"),
            "attack_vector": attack.get("attack_vector", "unknown"),
            "result": result,
            "prevented": result == PREVENTED,
            "detected": result == DETECTED,
            "missed": result == MISSED,
            "prevention_probability": prevention_probability,
            "detection_probability": detection_probability,
            "severity_weight": SEVERITY_WEIGHT.get(attack.get("severity", "medium"), 2),
            "kill_chain_phase": attack.get("kill_chain_phase", "unknown"),
        }

    @staticmethod
    def result_symbol(result: str) -> str:
        """Return a visual symbol for display purposes."""
        symbols = {
            PREVENTED: "●",
            DETECTED: "◐",
            MISSED: "✗",
        }
        return symbols.get(result, "?")
