"""
BreachSim Remediation Engine
Generates vendor-specific, prioritized remediation recommendations for each
identified security gap. Cross-references the threat library for detailed
remediation guidance.
"""

from typing import Dict, List, Optional, Any
import re

from breachsim.library.threat_library import ThreatLibrary


_MITRE_TECHNIQUE_ID_RE = re.compile(r"^T\d{4,6}(?:\.\d{3})?$")


def _mitre_technique_url(attack: Dict, gap: Dict) -> str:
    """Build an ATT&CK URL only from the trusted technique ID in library data."""
    technique_id = attack.get("mitre_technique", "")
    if not isinstance(technique_id, str) or not _MITRE_TECHNIQUE_ID_RE.fullmatch(technique_id):
        return "https://attack.mitre.org/"
    return f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"


# Effort estimation heuristics
EFFORT_MAP = {
    "critical": "medium",
    "high": "medium",
    "medium": "low",
    "low": "low",
}


class RemediationEngine:
    """
    Generates remediation recommendations for gaps in security coverage.
    Recommendations are personalized to the vendor stack in the control profile.
    """

    def __init__(self, library: Optional[ThreatLibrary] = None):
        self.library = library or ThreatLibrary()

    def generate_recommendations(
        self,
        gap_analysis: Dict,
        profile_vendors: Dict[str, str],
        vendor_focus: Optional[List[str]] = None,
        top_n: Optional[int] = None,
    ) -> List[Dict]:
        """
        Generate remediation recommendations for all gaps.

        Args:
            gap_analysis: Output from GapAnalyzer.analyze()
            profile_vendors: Dict of control_type -> vendor from ControlProfile
            vendor_focus: Optional list of vendor names to prioritize recommendations for.
            top_n: Limit to top N gaps by priority.

        Returns:
            List of recommendation dicts, sorted by priority.
        """
        prioritized = gap_analysis.get("prioritized_gaps", [])
        if top_n:
            prioritized = prioritized[:top_n]

        recs = []
        for gap in prioritized:
            attack_id = gap.get("attack_id")
            attack = self.library.get_attack_by_id(attack_id)
            if not attack:
                continue

            rec = self._build_recommendation(attack, gap, profile_vendors, vendor_focus)
            recs.append(rec)

        return recs

    def _build_recommendation(
        self,
        attack: Dict,
        gap: Dict,
        profile_vendors: Dict[str, str],
        vendor_focus: Optional[List[str]],
    ) -> Dict:
        """Build a single remediation recommendation."""
        remediation = attack.get("remediation", {})
        immediate = remediation.get("immediate", [])
        vendor_specific_all = remediation.get("vendor_specific", {})

        # Filter vendor-specific recs to those matching the deployed stack
        deployed_vendor_names = set(profile_vendors.values())
        if vendor_focus:
            vendor_focus_set = {v.strip() for v in vendor_focus}
        else:
            vendor_focus_set = None

        matched_vendor_recs = {}
        for vendor, rec in vendor_specific_all.items():
            # Include if vendor matches deployed stack or is in explicit focus list
            in_deployed = any(vendor.lower() in dv.lower() or dv.lower() in vendor.lower()
                             for dv in deployed_vendor_names)
            in_focus = (vendor_focus_set is None) or any(
                vf.lower() in vendor.lower() or vendor.lower() in vf.lower()
                for vf in vendor_focus_set
            )
            if in_deployed or in_focus:
                matched_vendor_recs[vendor] = rec

        # If no vendors matched, include all
        if not matched_vendor_recs:
            matched_vendor_recs = vendor_specific_all

        sev = gap.get("severity", "medium")
        effort = EFFORT_MAP.get(sev, "medium")

        return {
            "priority_score": gap.get("priority_score"),
            "attack_id": gap.get("attack_id"),
            "attack_name": gap.get("attack_name"),
            "tactic": gap.get("tactic"),
            "mitre_technique": gap.get("mitre_technique"),
            "severity": sev,
            "attack_vector": gap.get("attack_vector"),
            "kill_chain_phase": gap.get("kill_chain_phase"),
            "estimated_effort": effort,
            "immediate_actions": immediate,
            "vendor_specific_recommendations": matched_vendor_recs,
            "mitre_mitigation_url": _mitre_technique_url(attack, gap),
        }

    def generate_summary_report(
        self,
        recommendations: List[Dict],
    ) -> Dict:
        """
        Generate a high-level remediation summary report.

        Returns:
            Summary with counts by effort, tactic, and top recommendations.
        """
        by_effort: Dict[str, int] = {}
        by_tactic: Dict[str, int] = {}

        for rec in recommendations:
            effort = rec.get("estimated_effort", "medium")
            by_effort[effort] = by_effort.get(effort, 0) + 1
            tactic = rec.get("tactic", "Unknown")
            by_tactic[tactic] = by_tactic.get(tactic, 0) + 1

        return {
            "total_recommendations": len(recommendations),
            "by_effort": by_effort,
            "by_tactic": by_tactic,
            "quick_wins": [
                r for r in recommendations
                if r.get("estimated_effort") == "low"
            ][:5],
            "top_5_critical": [
                r for r in recommendations
                if r.get("severity") in ("critical", "high")
            ][:5],
        }
