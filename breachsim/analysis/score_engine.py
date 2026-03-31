"""
BreachSim Security Scoring Engine
Computes security posture scores: overall, prevention, detection,
per-tactic, and severity-weighted variants.
"""

from typing import Dict, List, Optional, Tuple


# Weights for severity levels in the overall score calculation
SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# Weight of prevention vs detection in the overall score (configurable)
PREVENTION_WEIGHT = 0.55
DETECTION_WEIGHT = 0.45


class ScoreEngine:
    """
    Computes security posture scores (0-100) from simulation results.
    Scores are severity-weighted so gaps in critical attacks have more impact
    than gaps in low-severity attacks.
    """

    def compute_score(self, simulation_results: Dict) -> Dict:
        """
        Compute all security posture scores from simulation results.

        Returns:
            Score report dict with overall score, component scores,
            per-tactic scores, and grade.
        """
        results = simulation_results.get("results", [])
        if not results:
            return self._empty_score()

        # Severity-weighted totals
        total_weight = 0
        prevented_weight = 0
        detected_weight = 0
        missed_weight = 0

        for r in results:
            w = SEVERITY_WEIGHT.get(r.get("severity", "medium"), 2)
            total_weight += w
            if r["result"] == "PREVENTED":
                prevented_weight += w
            elif r["result"] == "DETECTED":
                detected_weight += w
            else:
                missed_weight += w

        if total_weight == 0:
            return self._empty_score()

        prevention_score = round(prevented_weight / total_weight * 100, 1)
        non_prevented_weight = detected_weight + missed_weight
        detection_score = round(
            detected_weight / non_prevented_weight * 100, 1
        ) if non_prevented_weight > 0 else 100.0

        # Overall score: weighted combination
        overall_score = round(
            prevention_score * PREVENTION_WEIGHT + detection_score * DETECTION_WEIGHT, 1
        )

        # Per-tactic scores
        tactic_scores = self._compute_tactic_scores(results)

        # Severity breakdown scores
        severity_scores = self._compute_severity_scores(results)

        return {
            "overall_score": overall_score,
            "prevention_score": prevention_score,
            "detection_score": detection_score,
            "missed_score": round(missed_weight / total_weight * 100, 1),
            "grade": self._letter_grade(overall_score),
            "posture": self._posture_label(overall_score),
            "methodology": {
                "prevention_weight": PREVENTION_WEIGHT,
                "detection_weight": DETECTION_WEIGHT,
                "severity_weighted": True,
                "total_weight_units": total_weight,
            },
            "tactic_scores": tactic_scores,
            "severity_scores": severity_scores,
            "attack_counts": {
                "total": len(results),
                "prevented": sum(1 for r in results if r["result"] == "PREVENTED"),
                "detected": sum(1 for r in results if r["result"] == "DETECTED"),
                "missed": sum(1 for r in results if r["result"] == "MISSED"),
            },
        }

    def _compute_tactic_scores(self, results: List[Dict]) -> Dict[str, Dict]:
        """Compute per-tactic severity-weighted scores."""
        tactic_data: Dict[str, Dict] = {}

        for r in results:
            tactic = r.get("tactic", "Unknown")
            tactic_id = r.get("tactic_id", "")
            w = SEVERITY_WEIGHT.get(r.get("severity", "medium"), 2)

            if tactic not in tactic_data:
                tactic_data[tactic] = {
                    "tactic_id": tactic_id,
                    "total_weight": 0,
                    "prevented_weight": 0,
                    "detected_weight": 0,
                    "missed_weight": 0,
                    "attack_count": 0,
                }
            tactic_data[tactic]["total_weight"] += w
            tactic_data[tactic]["attack_count"] += 1
            if r["result"] == "PREVENTED":
                tactic_data[tactic]["prevented_weight"] += w
            elif r["result"] == "DETECTED":
                tactic_data[tactic]["detected_weight"] += w
            else:
                tactic_data[tactic]["missed_weight"] += w

        scores = {}
        for tactic, td in tactic_data.items():
            tw = td["total_weight"]
            if tw == 0:
                continue
            prev_score = round(td["prevented_weight"] / tw * 100, 1)
            non_prev = td["detected_weight"] + td["missed_weight"]
            det_score = round(
                td["detected_weight"] / non_prev * 100, 1
            ) if non_prev > 0 else 100.0
            overall = round(prev_score * PREVENTION_WEIGHT + det_score * DETECTION_WEIGHT, 1)
            scores[tactic] = {
                "tactic_id": td["tactic_id"],
                "overall_score": overall,
                "prevention_score": prev_score,
                "detection_score": det_score,
                "grade": self._letter_grade(overall),
                "attack_count": td["attack_count"],
            }
        return scores

    def _compute_severity_scores(self, results: List[Dict]) -> Dict[str, Dict]:
        """Compute coverage rate per severity level."""
        sev_data: Dict[str, Dict] = {}
        for r in results:
            sev = r.get("severity", "medium")
            if sev not in sev_data:
                sev_data[sev] = {"total": 0, "covered": 0}
            sev_data[sev]["total"] += 1
            if r["result"] != "MISSED":
                sev_data[sev]["covered"] += 1

        return {
            sev: {
                "total": d["total"],
                "covered": d["covered"],
                "coverage_pct": round(d["covered"] / d["total"] * 100, 1) if d["total"] else 0,
            }
            for sev, d in sev_data.items()
        }

    def _letter_grade(self, score: float) -> str:
        if score >= 90:
            return "A"
        elif score >= 80:
            return "B"
        elif score >= 70:
            return "C"
        elif score >= 60:
            return "D"
        else:
            return "F"

    def _posture_label(self, score: float) -> str:
        if score >= 85:
            return "Strong"
        elif score >= 70:
            return "Moderate"
        elif score >= 50:
            return "Weak"
        else:
            return "Critical Risk"

    def _empty_score(self) -> Dict:
        return {
            "overall_score": 0.0,
            "prevention_score": 0.0,
            "detection_score": 0.0,
            "missed_score": 100.0,
            "grade": "F",
            "posture": "Critical Risk",
            "methodology": {},
            "tactic_scores": {},
            "severity_scores": {},
            "attack_counts": {"total": 0, "prevented": 0, "detected": 0, "missed": 0},
        }
