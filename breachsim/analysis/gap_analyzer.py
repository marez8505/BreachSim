"""
BreachSim Gap Analyzer
Identifies prevention and detection gaps — attacks that are neither
prevented nor detected by the current security control configuration.
"""

from typing import Dict, List, Optional, Tuple


# Severity priority ordering
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class GapAnalyzer:
    """
    Analyzes simulation results to identify and prioritize security gaps.
    A gap is any attack with result == 'MISSED'.
    """

    def analyze(self, simulation_results: Dict) -> Dict:
        """
        Perform full gap analysis on simulation results.

        Args:
            simulation_results: Output from SimulationEngine.run_simulation()

        Returns:
            Gap analysis report dict.
        """
        all_results = simulation_results.get("results", [])
        gaps = [r for r in all_results if r.get("result") == "MISSED"]

        # Sort by severity (critical first), then by missing both controls
        gaps_sorted = sorted(gaps, key=lambda g: SEVERITY_ORDER.get(g.get("severity", "medium"), 3))

        by_tactic = self._gaps_by_tactic(gaps, all_results)
        by_severity = self._gaps_by_severity(gaps)
        by_vector = self._gaps_by_vector(gaps)
        high_risk_gaps = self._identify_high_risk_gaps(gaps)
        prioritized = self._prioritize_remediation(gaps)

        return {
            "total_gaps": len(gaps),
            "total_attacks": len(all_results),
            "gap_percentage": round(len(gaps) / len(all_results) * 100, 1) if all_results else 0,
            "by_tactic": by_tactic,
            "by_severity": by_severity,
            "by_vector": by_vector,
            "high_risk_gaps": high_risk_gaps,
            "prioritized_gaps": prioritized,
            "all_gaps": gaps_sorted,
        }

    def _gaps_by_tactic(
        self, gaps: List[Dict], all_results: List[Dict]
    ) -> Dict[str, Dict]:
        """Calculate gap count and percentage per MITRE tactic."""
        tactic_totals: Dict[str, int] = {}
        tactic_gaps: Dict[str, int] = {}

        for r in all_results:
            t = r.get("tactic", "Unknown")
            tactic_totals[t] = tactic_totals.get(t, 0) + 1

        for g in gaps:
            t = g.get("tactic", "Unknown")
            tactic_gaps[t] = tactic_gaps.get(t, 0) + 1

        result = {}
        for tactic, total in tactic_totals.items():
            gap_count = tactic_gaps.get(tactic, 0)
            result[tactic] = {
                "tactic_id": "",  # filled below
                "total_attacks": total,
                "gaps": gap_count,
                "gap_percentage": round(gap_count / total * 100, 1) if total else 0,
            }

        # Fill tactic_ids
        for r in all_results:
            t = r.get("tactic", "Unknown")
            if t in result and not result[t]["tactic_id"]:
                result[t]["tactic_id"] = r.get("tactic_id", "")

        return result

    def _gaps_by_severity(self, gaps: List[Dict]) -> Dict[str, int]:
        """Count gaps per severity level."""
        result: Dict[str, int] = {}
        for g in gaps:
            sev = g.get("severity", "medium")
            result[sev] = result.get(sev, 0) + 1
        return result

    def _gaps_by_vector(self, gaps: List[Dict]) -> Dict[str, int]:
        """Count gaps per attack vector."""
        result: Dict[str, int] = {}
        for g in gaps:
            vec = g.get("attack_vector", "unknown")
            result[vec] = result.get(vec, 0) + 1
        return result

    def _identify_high_risk_gaps(self, gaps: List[Dict]) -> List[Dict]:
        """
        Identify the highest-risk gaps:
        - Critical or high severity
        - No prevention AND no detection
        """
        high_risk = []
        for g in gaps:
            sev = g.get("severity", "medium")
            if sev in ("critical", "high"):
                high_risk.append({
                    "attack_id": g.get("attack_id"),
                    "attack_name": g.get("attack_name"),
                    "tactic": g.get("tactic"),
                    "mitre_technique": g.get("mitre_technique"),
                    "severity": sev,
                    "attack_vector": g.get("attack_vector"),
                    "prevention_probability": g.get("prevention_probability", 0),
                    "detection_probability": g.get("detection_probability", 0),
                })
        return sorted(high_risk, key=lambda x: SEVERITY_ORDER.get(x["severity"], 2))

    def _prioritize_remediation(self, gaps: List[Dict]) -> List[Dict]:
        """
        Sort gaps into a prioritized remediation list.
        Priority = severity_weight * (1 - max(prevention_prob, detection_prob))
        """
        SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        prioritized = []
        for g in gaps:
            sev = g.get("severity", "medium")
            weight = SEVERITY_WEIGHT.get(sev, 2)
            best_existing = max(
                g.get("prevention_probability", 0),
                g.get("detection_probability", 0),
            )
            priority_score = weight * (1.0 - best_existing)
            prioritized.append({
                "priority_score": round(priority_score, 3),
                "attack_id": g.get("attack_id"),
                "attack_name": g.get("attack_name"),
                "tactic": g.get("tactic"),
                "mitre_technique": g.get("mitre_technique"),
                "severity": sev,
                "attack_vector": g.get("attack_vector"),
                "kill_chain_phase": g.get("kill_chain_phase"),
            })
        return sorted(prioritized, key=lambda x: x["priority_score"], reverse=True)

    def top_n_gaps(self, gap_analysis: Dict, n: int = 20) -> List[Dict]:
        """Return the top N highest-priority gaps."""
        return gap_analysis.get("prioritized_gaps", [])[:n]
