"""
BreachSim Trend Tracker
Tracks security posture scores over time, stores historical data,
and detects score drift (improvement or regression).
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple


TREND_FILE_DEFAULT = "breachsim_trend_history.json"


class TrendTracker:
    """
    Persists simulation scores to a JSON history file and provides
    trend analysis (drift detection, improvement tracking).
    """

    def __init__(self, history_file: Optional[str] = None):
        self.history_file = Path(history_file or TREND_FILE_DEFAULT)
        self._history: List[Dict] = self._load()

    def _load(self) -> List[Dict]:
        if self.history_file.exists():
            with open(self.history_file, "r", encoding="utf-8") as f:
                return json.load(f)
        return []

    def _save(self):
        self.history_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.history_file, "w", encoding="utf-8") as f:
            json.dump(self._history, f, indent=2)

    def record(
        self,
        score_data: Dict,
        simulation_results: Dict,
        label: Optional[str] = None,
    ) -> Dict:
        """
        Record a simulation run's scores to the history.

        Returns:
            The trend entry that was stored.
        """
        profile = simulation_results.get("profile", {})
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "label": label,
            "simulation_id": simulation_results.get("simulation_id"),
            "profile_name": profile.get("name"),
            "profile_id": profile.get("profile_id"),
            "overall_score": score_data.get("overall_score"),
            "prevention_score": score_data.get("prevention_score"),
            "detection_score": score_data.get("detection_score"),
            "grade": score_data.get("grade"),
            "posture": score_data.get("posture"),
            "attack_counts": score_data.get("attack_counts", {}),
        }
        self._history.append(entry)
        self._save()
        return entry

    def get_history(
        self,
        profile_id: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[Dict]:
        """Return trend history, optionally filtered by profile."""
        history = self._history
        if profile_id:
            history = [e for e in history if e.get("profile_id") == profile_id]
        if limit:
            history = history[-limit:]
        return history

    def detect_drift(
        self,
        profile_id: Optional[str] = None,
        baseline_index: int = 0,
        current_index: int = -1,
    ) -> Dict:
        """
        Detect score drift between two runs.

        Returns:
            Drift report with direction, magnitude, and changed areas.
        """
        history = self.get_history(profile_id=profile_id)
        if len(history) < 2:
            return {"status": "insufficient_data", "message": "Need at least 2 runs for drift detection"}

        try:
            baseline = history[baseline_index]
            current = history[current_index]
        except IndexError:
            return {"status": "error", "message": "Invalid history index"}

        overall_delta = (current.get("overall_score", 0) or 0) - (baseline.get("overall_score", 0) or 0)
        prev_delta = (current.get("prevention_score", 0) or 0) - (baseline.get("prevention_score", 0) or 0)
        det_delta = (current.get("detection_score", 0) or 0) - (baseline.get("detection_score", 0) or 0)

        direction = "stable"
        if overall_delta > 2.0:
            direction = "improved"
        elif overall_delta < -2.0:
            direction = "regressed"

        return {
            "status": "ok",
            "baseline": baseline,
            "current": current,
            "direction": direction,
            "overall_delta": round(overall_delta, 1),
            "prevention_delta": round(prev_delta, 1),
            "detection_delta": round(det_delta, 1),
            "significant": abs(overall_delta) > 5.0,
            "summary": (
                f"Score {'improved' if overall_delta > 0 else 'declined' if overall_delta < 0 else 'unchanged'} "
                f"by {abs(overall_delta):.1f} points "
                f"({baseline.get('overall_score', 0):.1f} → {current.get('overall_score', 0):.1f})"
            ),
        }

    def compare_profiles(
        self, results_a: Dict, score_a: Dict, results_b: Dict, score_b: Dict
    ) -> Dict:
        """
        Compare two simulation runs (potentially different profiles or time periods).
        Returns a side-by-side comparison dict.
        """
        profile_a = results_a.get("profile", {})
        profile_b = results_b.get("profile", {})

        return {
            "profile_a": {
                "name": profile_a.get("name"),
                "overall_score": score_a.get("overall_score"),
                "prevention_score": score_a.get("prevention_score"),
                "detection_score": score_a.get("detection_score"),
                "grade": score_a.get("grade"),
                "attack_counts": score_a.get("attack_counts", {}),
            },
            "profile_b": {
                "name": profile_b.get("name"),
                "overall_score": score_b.get("overall_score"),
                "prevention_score": score_b.get("prevention_score"),
                "detection_score": score_b.get("detection_score"),
                "grade": score_b.get("grade"),
                "attack_counts": score_b.get("attack_counts", {}),
            },
            "delta": {
                "overall_score": round(
                    (score_b.get("overall_score") or 0) - (score_a.get("overall_score") or 0), 1
                ),
                "prevention_score": round(
                    (score_b.get("prevention_score") or 0) - (score_a.get("prevention_score") or 0), 1
                ),
                "detection_score": round(
                    (score_b.get("detection_score") or 0) - (score_a.get("detection_score") or 0), 1
                ),
            },
        }
