"""
BreachSim MITRE ATT&CK Coverage Mapper
Generates a full ATT&CK matrix visualization showing prevention and detection
coverage per tactic and technique.
"""

from typing import Dict, List, Optional, Tuple


# MITRE ATT&CK Tactic display order
TACTIC_DISPLAY_ORDER = [
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Priv. Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0010", "Exfiltration"),
    ("TA0011", "C2"),
    ("TA0040", "Impact"),
]

# Coverage symbols
SYM_PREVENTED_DETECTED = "●"  # Fully covered
SYM_DETECTED_ONLY = "◐"       # Detected but not prevented
SYM_PREVENTED_ONLY = "○"      # Prevented but not detected
SYM_MISSED = "✗"              # No coverage — gap
SYM_UNKNOWN = "?"


class MitreMapper:
    """
    Produces an ATT&CK matrix coverage visualization and per-tactic
    coverage percentage data.
    """

    def generate_coverage_matrix(self, simulation_results: Dict) -> Dict:
        """
        Generate full ATT&CK coverage matrix data.

        Returns:
            Dict with tactic_coverage (per-tactic stats) and technique_map
            (per-technique result).
        """
        results = simulation_results.get("results", [])

        # Build technique map: technique_id -> result
        technique_map: Dict[str, Dict] = {}
        tactic_data: Dict[str, Dict] = {}

        for r in results:
            tech = r.get("mitre_technique", "?")
            tactic = r.get("tactic", "Unknown")
            tactic_id = r.get("tactic_id", "")
            result = r.get("result", "MISSED")

            # Track per-technique (use best result if same technique appears multiple times)
            if tech not in technique_map:
                technique_map[tech] = {
                    "technique": tech,
                    "technique_name": r.get("mitre_technique_name", ""),
                    "tactic": tactic,
                    "tactic_id": tactic_id,
                    "result": result,
                    "severity": r.get("severity", "medium"),
                    "symbol": self._result_symbol(result),
                }
            else:
                # Prefer PREVENTED > DETECTED > MISSED
                existing = technique_map[tech]["result"]
                if self._result_rank(result) > self._result_rank(existing):
                    technique_map[tech]["result"] = result
                    technique_map[tech]["symbol"] = self._result_symbol(result)

            # Accumulate tactic stats
            if tactic not in tactic_data:
                tactic_data[tactic] = {
                    "tactic_id": tactic_id,
                    "total": 0,
                    "prevented": 0,
                    "detected": 0,
                    "missed": 0,
                }
            tactic_data[tactic]["total"] += 1
            tactic_data[tactic][result.lower()] += 1

        # Compute per-tactic coverage percentages
        tactic_coverage = {}
        for tactic, td in tactic_data.items():
            total = td["total"]
            covered = td["prevented"] + td["detected"]
            tactic_coverage[tactic] = {
                "tactic_id": td["tactic_id"],
                "total": total,
                "prevented": td["prevented"],
                "detected": td["detected"],
                "missed": td["missed"],
                "coverage_pct": round(covered / total * 100, 1) if total else 0,
                "prevention_pct": round(td["prevented"] / total * 100, 1) if total else 0,
                "detection_pct": round(td["detected"] / total * 100, 1) if total else 0,
            }

        return {
            "tactic_coverage": tactic_coverage,
            "technique_map": technique_map,
            "total_techniques": len(technique_map),
            "prevented_count": sum(1 for v in technique_map.values() if v["result"] == "PREVENTED"),
            "detected_count": sum(1 for v in technique_map.values() if v["result"] == "DETECTED"),
            "missed_count": sum(1 for v in technique_map.values() if v["result"] == "MISSED"),
        }

    def render_text_matrix(self, simulation_results: Dict) -> str:
        """
        Render a text-based ATT&CK matrix suitable for terminal display.
        Columns = Tactics, Rows = Techniques.
        """
        coverage = self.generate_coverage_matrix(simulation_results)
        tactic_coverage = coverage["tactic_coverage"]
        technique_map = coverage["technique_map"]

        # Group techniques by tactic
        by_tactic: Dict[str, List[Dict]] = {}
        for tech_data in technique_map.values():
            t = tech_data["tactic"]
            by_tactic.setdefault(t, []).append(tech_data)

        lines = []
        lines.append("")
        lines.append("╔══════════════════════════════════════════════════════════════════════════╗")
        lines.append("║           BREACHSIM — MITRE ATT&CK COVERAGE MATRIX                      ║")
        lines.append("╠══════════════════════════════════════════════════════════════════════════╣")
        lines.append("║  ● = Prevented + Detected  ◐ = Detected Only  ○ = Prevented Only  ✗ = Gap ║")
        lines.append("╚══════════════════════════════════════════════════════════════════════════╝")
        lines.append("")

        # Per-tactic sections
        for tactic_id, tactic_name in TACTIC_DISPLAY_ORDER:
            # Find tactic by ID
            tactic_real_name = None
            coverage_data = None
            for tname, tc in tactic_coverage.items():
                if tc.get("tactic_id") == tactic_id:
                    tactic_real_name = tname
                    coverage_data = tc
                    break

            if not coverage_data:
                continue

            pct = coverage_data["coverage_pct"]
            bar = self._coverage_bar(pct)
            lines.append(
                f"  [{tactic_id}] {tactic_real_name:<30} Coverage: {bar} {pct:5.1f}%"
                f"  (P:{coverage_data['prevented']} D:{coverage_data['detected']} ✗:{coverage_data['missed']})"
            )

            techs = by_tactic.get(tactic_real_name, [])
            techs_sorted = sorted(techs, key=lambda x: x.get("technique", ""))
            for tech in techs_sorted:
                sym = tech.get("symbol", "?")
                tech_id = tech.get("technique", "")
                tech_name = tech.get("technique_name", "")[:40]
                sev = tech.get("severity", "")[0].upper() if tech.get("severity") else "?"
                lines.append(f"      {sym}  {tech_id:<12} {tech_name:<42} [{sev}]")
            lines.append("")

        # Summary
        lines.append("─" * 78)
        total = coverage["total_techniques"]
        prevented = coverage["prevented_count"]
        detected = coverage["detected_count"]
        missed = coverage["missed_count"]
        overall_pct = round((prevented + detected) / total * 100, 1) if total else 0
        lines.append(f"  OVERALL COVERAGE: {overall_pct}%  |  ● Prevented: {prevented}  ◐ Detected: {detected}  ✗ Missed: {missed}  |  Total: {total}")
        lines.append("─" * 78)

        return "\n".join(lines)

    def _coverage_bar(self, pct: float, width: int = 20) -> str:
        """Generate a simple ASCII progress bar."""
        filled = int(pct / 100 * width)
        return "█" * filled + "░" * (width - filled)

    def _result_symbol(self, result: str) -> str:
        """Map result to display symbol."""
        return {
            "PREVENTED": "●",
            "DETECTED": "◐",
            "MISSED": "✗",
        }.get(result, "?")

    def _result_rank(self, result: str) -> int:
        """Higher rank = better coverage outcome."""
        return {"PREVENTED": 2, "DETECTED": 1, "MISSED": 0}.get(result, 0)
