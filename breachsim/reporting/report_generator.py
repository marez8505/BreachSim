"""
BreachSim Report Generator
Generates HTML and JSON reports from simulation results.
Uses Jinja2 templates for HTML output.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Any

try:
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False

from breachsim.analysis.gap_analyzer import GapAnalyzer
from breachsim.analysis.score_engine import ScoreEngine
from breachsim.analysis.mitre_mapper import MitreMapper
from breachsim.analysis.remediation_engine import RemediationEngine


TEMPLATES_DIR = Path(__file__).parent / "templates"


class ReportGenerator:
    """
    Generates comprehensive technical and executive reports in HTML or JSON format.
    """

    def __init__(self):
        self.gap_analyzer = GapAnalyzer()
        self.score_engine = ScoreEngine()
        self.mitre_mapper = MitreMapper()
        self.remediation_engine = RemediationEngine()

        if JINJA2_AVAILABLE:
            self._env = Environment(
                loader=FileSystemLoader(str(TEMPLATES_DIR)),
                autoescape=select_autoescape(["html"]),
            )
        else:
            self._env = None

    def generate_report(
        self,
        simulation_results: Dict,
        report_type: str = "full",
        output_format: str = "html",
        output_dir: str = "./report/",
        vendor_focus: Optional[List[str]] = None,
    ) -> str:
        """
        Generate a report and save it to output_dir.

        Args:
            simulation_results: Output from SimulationEngine.run_simulation()
            report_type: 'full' or 'executive'
            output_format: 'html' or 'json'
            output_dir: Directory to save report
            vendor_focus: Optional vendor focus for remediation recs

        Returns:
            Path to generated report file.
        """
        output_dir_path = Path(output_dir)
        output_dir_path.mkdir(parents=True, exist_ok=True)

        # Build report data
        report_data = self._build_report_data(simulation_results, vendor_focus)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        profile_id = simulation_results.get("profile", {}).get("profile_id", "UNKNOWN")

        if output_format == "json":
            filename = f"breachsim_{report_type}_{profile_id}_{timestamp}.json"
            out_path = output_dir_path / filename
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=2)
            return str(out_path)

        # HTML output
        if not JINJA2_AVAILABLE:
            # Fall back to embedded minimal HTML
            return self._generate_fallback_html(report_data, output_dir_path, report_type, timestamp, profile_id)

        template_name = (
            "full_report.html" if report_type == "full" else "executive_summary.html"
        )
        try:
            template = self._env.get_template(template_name)
        except Exception:
            return self._generate_fallback_html(report_data, output_dir_path, report_type, timestamp, profile_id)

        html_content = template.render(**report_data)
        filename = f"breachsim_{report_type}_{profile_id}_{timestamp}.html"
        out_path = output_dir_path / filename
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(html_content)
        return str(out_path)

    def _build_report_data(
        self,
        simulation_results: Dict,
        vendor_focus: Optional[List[str]] = None,
    ) -> Dict:
        """Assemble all report data from simulation results."""
        score_data = self.score_engine.compute_score(simulation_results)
        gap_analysis = self.gap_analyzer.analyze(simulation_results)
        coverage_matrix = self.mitre_mapper.generate_coverage_matrix(simulation_results)
        profile_vendors = simulation_results.get("profile", {}).get("vendors", {})
        recommendations = self.remediation_engine.generate_recommendations(
            gap_analysis=gap_analysis,
            profile_vendors=profile_vendors,
            vendor_focus=vendor_focus,
            top_n=20,
        )

        return {
            "report_generated": datetime.now(timezone.utc).isoformat(),
            "simulation": simulation_results,
            "scores": score_data,
            "gaps": gap_analysis,
            "coverage": coverage_matrix,
            "recommendations": recommendations,
            "profile": simulation_results.get("profile", {}),
        }

    def _generate_fallback_html(
        self,
        report_data: Dict,
        output_dir: Path,
        report_type: str,
        timestamp: str,
        profile_id: str,
    ) -> str:
        """Generate a minimal HTML report without Jinja2."""
        scores = report_data.get("scores", {})
        gaps = report_data.get("gaps", {})
        profile = report_data.get("profile", {})

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>BreachSim Report — {profile.get('name', 'Unknown')}</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 20px; }}
  h1 {{ color: #58a6ff; border-bottom: 2px solid #30363d; padding-bottom: 10px; }}
  h2 {{ color: #79c0ff; margin-top: 30px; }}
  .score-box {{ display: inline-block; padding: 15px 25px; border-radius: 8px; background: #161b22;
                border: 1px solid #30363d; margin: 10px; text-align: center; }}
  .score-num {{ font-size: 2.5em; font-weight: bold; color: #58a6ff; }}
  .score-label {{ color: #8b949e; font-size: 0.9em; }}
  table {{ width: 100%; border-collapse: collapse; margin: 15px 0; }}
  th {{ background: #161b22; color: #58a6ff; padding: 10px; text-align: left; border: 1px solid #30363d; }}
  td {{ padding: 8px 10px; border: 1px solid #21262d; }}
  tr:nth-child(even) {{ background: #161b22; }}
  .badge-critical {{ color: #ff7b72; font-weight: bold; }}
  .badge-high {{ color: #ffa657; font-weight: bold; }}
  .badge-medium {{ color: #f0883e; }}
  .badge-low {{ color: #56d364; }}
  .missed {{ color: #ff7b72; }}
  .prevented {{ color: #56d364; }}
  .detected {{ color: #79c0ff; }}
</style>
</head>
<body>
<h1>BreachSim Security Posture Report</h1>
<p><strong>Profile:</strong> {profile.get('name', 'N/A')} | <strong>Generated:</strong> {report_data.get('report_generated', '')}</p>

<h2>Security Scores</h2>
<div>
  <div class="score-box"><div class="score-num">{scores.get('overall_score', 0):.1f}</div><div class="score-label">Overall Score</div></div>
  <div class="score-box"><div class="score-num">{scores.get('prevention_score', 0):.1f}</div><div class="score-label">Prevention Score</div></div>
  <div class="score-box"><div class="score-num">{scores.get('detection_score', 0):.1f}</div><div class="score-label">Detection Score</div></div>
  <div class="score-box"><div class="score-num">{scores.get('grade', 'F')}</div><div class="score-label">Grade</div></div>
</div>

<h2>Gap Summary</h2>
<p>Total Gaps: <strong class="missed">{gaps.get('total_gaps', 0)}</strong> out of {gaps.get('total_attacks', 0)} attacks ({gaps.get('gap_percentage', 0):.1f}% gap rate)</p>

<h2>Top Priority Gaps</h2>
<table>
<tr><th>Priority</th><th>Attack</th><th>Tactic</th><th>Technique</th><th>Severity</th><th>Vector</th></tr>
"""
        for i, gap in enumerate(gaps.get("prioritized_gaps", [])[:20], 1):
            sev = gap.get('severity', 'medium')
            html += f"""<tr>
  <td>#{i}</td>
  <td>{gap.get('attack_name', '')}</td>
  <td>{gap.get('tactic', '')}</td>
  <td>{gap.get('mitre_technique', '')}</td>
  <td class="badge-{sev}">{sev.upper()}</td>
  <td>{gap.get('attack_vector', '')}</td>
</tr>"""

        html += """</table>
<p style="color:#8b949e; font-size:0.85em; margin-top:40px;">
  Generated by BreachSim v1.0.0 | Author: Edward Marez | MIT License<br>
  Modeled after Picus Security Control Validation concepts.
</p>
</body></html>"""

        filename = f"breachsim_{report_type}_{profile_id}_{timestamp}.html"
        out_path = output_dir / filename
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(html)
        return str(out_path)
