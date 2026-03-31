"""
BreachSim Executive Report Generator
Generates a concise, non-technical executive summary of security posture.
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional


class ExecutiveReport:
    """
    Generates executive-level summaries suitable for C-suite and board reporting.
    Focuses on business risk, not technical detail.
    """

    # Risk narrative by posture
    POSTURE_NARRATIVES = {
        "Strong": (
            "The organization demonstrates a mature security posture with effective controls "
            "across multiple layers. The current configuration successfully prevents or detects "
            "the majority of simulated attacks, reducing business risk significantly."
        ),
        "Moderate": (
            "The organization has a foundational security stack in place, but notable gaps remain "
            "that could be exploited by motivated attackers. Key controls need tuning or expansion "
            "to move from detection-only to active prevention for high-severity attacks."
        ),
        "Weak": (
            "Significant security gaps exist that present substantial business risk. An attacker "
            "with moderate capability could achieve lateral movement and data exfiltration with "
            "limited likelihood of detection. Immediate investment in security controls is recommended."
        ),
        "Critical Risk": (
            "The organization's current security posture leaves it highly vulnerable to cyber threats. "
            "Most attack categories would go undetected, representing existential business risk including "
            "ransomware, data theft, and regulatory penalties. Emergency security investment is required."
        ),
    }

    def generate(
        self,
        simulation_results: Dict,
        score_data: Dict,
        gap_analysis: Dict,
    ) -> Dict:
        """
        Generate the executive report data structure.

        Returns:
            Executive summary dict.
        """
        profile = simulation_results.get("profile", {})
        counts = score_data.get("attack_counts", {})
        posture = score_data.get("posture", "Unknown")
        overall = score_data.get("overall_score", 0)

        # Key findings (top 5 high-risk gaps)
        key_findings = []
        for gap in gap_analysis.get("high_risk_gaps", [])[:5]:
            key_findings.append({
                "risk": f"{gap.get('tactic')} — {gap.get('attack_name')}",
                "technique": gap.get("mitre_technique"),
                "severity": gap.get("severity"),
                "business_impact": self._map_to_business_impact(gap),
            })

        # Tactic coverage for exec view
        tactic_scores = score_data.get("tactic_scores", {})
        weak_tactics = [
            {"tactic": t, "score": v["overall_score"], "grade": v["grade"]}
            for t, v in tactic_scores.items()
            if v["overall_score"] < 60
        ]
        weak_tactics.sort(key=lambda x: x["score"])

        # Investment recommendations
        investments = self._recommend_investments(gap_analysis, score_data)

        return {
            "executive_summary": {
                "report_date": datetime.now(timezone.utc).strftime("%B %d, %Y"),
                "organization_profile": profile.get("name", "Unknown"),
                "security_posture": posture,
                "overall_score": overall,
                "grade": score_data.get("grade", "F"),
                "narrative": self.POSTURE_NARRATIVES.get(posture, ""),
            },
            "risk_metrics": {
                "total_attack_simulations": counts.get("total", 0),
                "attacks_prevented": counts.get("prevented", 0),
                "attacks_detected_not_prevented": counts.get("detected", 0),
                "attacks_undetected": counts.get("missed", 0),
                "undetected_rate": round(
                    counts.get("missed", 0) / max(counts.get("total", 1), 1) * 100, 1
                ),
                "prevention_rate": round(
                    counts.get("prevented", 0) / max(counts.get("total", 1), 1) * 100, 1
                ),
            },
            "key_risk_findings": key_findings,
            "weakest_areas": weak_tactics[:3],
            "investment_recommendations": investments,
            "benchmarks": {
                "industry_average_score": 54.0,
                "top_quartile_score": 78.0,
                "your_score": overall,
                "percentile_estimate": self._estimate_percentile(overall),
            },
        }

    def _map_to_business_impact(self, gap: Dict) -> str:
        """Map a gap to a business-language risk statement."""
        tactic = gap.get("tactic", "").lower()
        if "ransomware" in tactic or "impact" in tactic:
            return "Business disruption, operational downtime, ransom demands"
        elif "exfiltration" in tactic:
            return "Data theft, regulatory fines (GDPR/CCPA), competitive damage"
        elif "credential" in tactic:
            return "Account takeover, unauthorized access to sensitive systems"
        elif "lateral" in tactic:
            return "Attacker can move from one compromised system to all systems"
        elif "initial" in tactic:
            return "Attacker can gain foothold in the network"
        elif "c2" in tactic or "command" in tactic:
            return "Attacker maintains persistent control, evading detection"
        else:
            return "Increased attacker capability and dwell time"

    def _recommend_investments(self, gap_analysis: Dict, score_data: Dict) -> List[Dict]:
        """Generate investment recommendations based on gaps."""
        by_tactic = gap_analysis.get("by_tactic", {})
        recs = []

        # Identify tactics with highest gap rates
        sorted_tactics = sorted(
            by_tactic.items(),
            key=lambda x: x[1].get("gap_percentage", 0),
            reverse=True,
        )

        for tactic, data in sorted_tactics[:3]:
            gap_pct = data.get("gap_percentage", 0)
            recs.append({
                "priority": len(recs) + 1,
                "area": tactic,
                "current_gap_rate": f"{gap_pct:.0f}%",
                "recommendation": f"Improve {tactic} detection and prevention coverage",
                "estimated_roi": "High" if gap_pct > 50 else "Medium",
            })

        return recs

    def _estimate_percentile(self, score: float) -> str:
        """Estimate industry percentile from score."""
        if score >= 85:
            return "Top 10%"
        elif score >= 75:
            return "Top 25%"
        elif score >= 60:
            return "Top 50%"
        elif score >= 45:
            return "Bottom 40%"
        else:
            return "Bottom 20%"
