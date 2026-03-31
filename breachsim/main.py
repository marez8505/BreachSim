"""
BreachSim CLI Entry Point
Provides a rich command-line interface for all BreachSim capabilities.

Usage:
  python -m breachsim simulate --profile enterprise_advanced --output ./results/
  python -m breachsim scenario --name ransomware_campaign --profile enterprise_advanced
  python -m breachsim gaps --results ./results/simulation.json --top 20
  python -m breachsim coverage --results ./results/simulation.json
  python -m breachsim score --results ./results/simulation.json
  python -m breachsim compare --baseline ./results/run1.json --current ./results/run2.json
  python -m breachsim remediate --results ./results/simulation.json --vendor-focus Splunk,CrowdStrike
  python -m breachsim report --results ./results/simulation.json --format html --type full
  python -m breachsim demo
"""

import argparse
import json
import os
import sys
from pathlib import Path

from breachsim.utils import print_banner, format_score_summary, severity_color, RESET_COLOR
from breachsim.library.threat_library import ThreatLibrary
from breachsim.controls.control_profile import ControlProfile
from breachsim.engine.simulation_engine import SimulationEngine
from breachsim.engine.scenario_runner import ScenarioRunner
from breachsim.analysis.gap_analyzer import GapAnalyzer
from breachsim.analysis.mitre_mapper import MitreMapper
from breachsim.analysis.score_engine import ScoreEngine
from breachsim.analysis.trend_tracker import TrendTracker
from breachsim.analysis.remediation_engine import RemediationEngine
from breachsim.reporting.report_generator import ReportGenerator


def cmd_simulate(args):
    """Run simulation against a control profile."""
    print_banner()
    print(f"[*] Loading profile: {args.profile}")
    try:
        profile = ControlProfile.from_name(args.profile)
    except FileNotFoundError:
        try:
            profile = ControlProfile(profile_path=args.profile)
        except Exception as e:
            print(f"[!] Error loading profile: {e}")
            sys.exit(1)

    print(f"[*] Profile: {profile.name}")
    print(f"[*] Deployed controls: {', '.join(profile.get_deployed_controls())}")

    library = ThreatLibrary()
    stats = library.get_attack_stats()
    print(f"[*] Loaded threat library: {stats['total_attacks']} attacks across {stats['total_tactics']} tactics")

    engine = SimulationEngine(library=library, seed=args.seed)

    print(f"\n[*] Running simulation...\n")
    tactic_filter = args.tactics.split(",") if hasattr(args, "tactics") and args.tactics else None
    results = engine.run_simulation(
        profile=profile,
        tactic_filter=tactic_filter,
        verbose=args.verbose,
    )

    # Display summary
    summary = results["summary"]
    print(f"\n{'─' * 60}")
    print(f"  SIMULATION COMPLETE — {profile.name}")
    print(f"{'─' * 60}")
    print(f"  Total Attacks Simulated: {summary['total_attacks']}")
    print(f"  Prevented:  {summary['prevented']} ({summary['prevention_rate']:.1%})")
    print(f"  Detected:   {summary['detected']} ({summary['detection_rate']:.1%} of remaining)")
    print(f"  MISSED:     {summary['missed']} (GAPS)")
    print(f"{'─' * 60}\n")

    # Compute and display score
    scorer = ScoreEngine()
    score = scorer.compute_score(results)
    print("[*] Security Posture Score:")
    print(format_score_summary(score))

    # Save results
    output = args.output or "./results/"
    Path(output).mkdir(parents=True, exist_ok=True)
    profile_id = profile.profile_id.lower()
    out_file = os.path.join(output, f"simulation_{profile_id}.json")
    engine.save_results(results, out_file)
    print(f"\n[+] Results saved to: {out_file}")

    # Record trend
    tracker = TrendTracker(os.path.join(output, "trend_history.json"))
    tracker.record(score, results)
    print("[+] Score recorded to trend history.")

    return results, score


def cmd_scenario(args):
    """Run an attack scenario (kill chain)."""
    print_banner()
    print(f"[*] Loading profile: {args.profile}")
    try:
        profile = ControlProfile.from_name(args.profile)
    except FileNotFoundError:
        profile = ControlProfile(profile_path=args.profile)

    runner = ScenarioRunner(seed=getattr(args, "seed", None))
    print(f"[*] Running scenario: {args.name}")
    print(f"[*] Against profile: {profile.name}\n")

    result = runner.run_scenario(
        scenario_name=args.name,
        profile=profile,
        verbose=True,
    )

    # Display kill chain results
    print(f"\n{'═' * 70}")
    print(f"  SCENARIO: {result['scenario_name']}")
    print(f"  THREAT ACTOR: {result.get('threat_actor', 'Unknown')}")
    print(f"  OUTCOME: {result['outcome']}")
    print(f"{'═' * 70}")

    outcome_color = {
        "FULLY_COMPROMISED": "\033[91m",
        "PARTIAL_COMPROMISE": "\033[93m",
        "BLOCKED": "\033[92m",
    }.get(result["outcome"], "")

    for stage_result in result["stage_results"]:
        res = stage_result.get("result", "SKIPPED")
        stage = stage_result.get("stage")
        label = stage_result.get("stage_label", "")
        attack_id = stage_result.get("attack_id", "")
        sev = stage_result.get("severity", "")

        if res == "SKIPPED":
            sym = "  ○"
            color = "\033[90m"  # gray
        elif res == "PREVENTED":
            sym = "  ●"
            color = "\033[92m"  # green
        elif res == "DETECTED":
            sym = "  ◐"
            color = "\033[94m"  # blue
        else:  # MISSED
            sym = "  ✗"
            color = "\033[91m"  # red

        print(f"{color}{sym} Stage {stage:2d}: {label:<35} [{attack_id}] {res}{RESET_COLOR}")

    print(f"\n  Stages: Total={result['stages_total']}  "
          f"Blocked={result['stages_blocked']}  "
          f"Detected={result['stages_detected']}  "
          f"Missed={result['stages_missed']}  "
          f"Skipped={result['stages_skipped']}")

    if result.get("stop_reason"):
        print(f"\n  Kill chain stopped at stage {result['stopped_at_stage']}")
        print(f"  Reason: {result['stop_reason']}")

    # Save
    output = getattr(args, "output", "./results/")
    Path(output).mkdir(parents=True, exist_ok=True)
    out_file = os.path.join(output, f"scenario_{args.name}_{profile.profile_id.lower()}.json")
    with open(out_file, "w") as f:
        json.dump(result, f, indent=2)
    print(f"\n[+] Scenario results saved to: {out_file}")


def cmd_gaps(args):
    """Show gap analysis from saved simulation results."""
    with open(args.results, "r") as f:
        results = json.load(f)

    analyzer = GapAnalyzer()
    gap_analysis = analyzer.analyze(results)
    top_n = args.top or 20
    top_gaps = analyzer.top_n_gaps(gap_analysis, n=top_n)

    print(f"\n{'─' * 70}")
    print(f"  GAP ANALYSIS — {results.get('profile', {}).get('name', 'Unknown')}")
    print(f"{'─' * 70}")
    print(f"  Total Gaps: {gap_analysis['total_gaps']} / {gap_analysis['total_attacks']} ({gap_analysis['gap_percentage']}%)")
    print()

    print(f"  Gaps by Severity:")
    for sev, count in sorted(gap_analysis.get("by_severity", {}).items()):
        color = severity_color(sev)
        print(f"    {color}{sev.upper():<10}{RESET_COLOR}: {count}")

    print(f"\n  Top {len(top_gaps)} Priority Gaps:")
    print(f"  {'#':<3} {'Attack':<40} {'Tactic':<20} {'Technique':<12} {'Sev':<10}")
    print(f"  {'─' * 3} {'─' * 40} {'─' * 20} {'─' * 12} {'─' * 10}")
    for i, gap in enumerate(top_gaps, 1):
        color = severity_color(gap.get("severity", "medium"))
        print(
            f"  {i:<3} {gap.get('attack_name', '')[:40]:<40} "
            f"{gap.get('tactic', '')[:20]:<20} "
            f"{gap.get('mitre_technique', ''):<12} "
            f"{color}{gap.get('severity', ''):<10}{RESET_COLOR}"
        )
    print()


def cmd_coverage(args):
    """Display MITRE ATT&CK coverage matrix."""
    with open(args.results, "r") as f:
        results = json.load(f)

    mapper = MitreMapper()
    print(mapper.render_text_matrix(results))


def cmd_score(args):
    """Display security posture score."""
    with open(args.results, "r") as f:
        results = json.load(f)

    scorer = ScoreEngine()
    score = scorer.compute_score(results)

    print(f"\n{'═' * 60}")
    print(f"  SECURITY POSTURE SCORE — {results.get('profile', {}).get('name', 'Unknown')}")
    print(f"{'═' * 60}")
    print(format_score_summary(score))
    print()

    print(f"  Per-Tactic Scores:")
    tactic_scores = score.get("tactic_scores", {})
    sorted_tactics = sorted(tactic_scores.items(), key=lambda x: x[1]["overall_score"])
    for tactic, ts in sorted_tactics:
        grade = ts["grade"]
        overall = ts["overall_score"]
        prev = ts["prevention_score"]
        det = ts["detection_score"]
        bar_width = int(overall / 5)
        bar = "█" * bar_width + "░" * (20 - bar_width)
        color = "\033[92m" if overall >= 70 else "\033[93m" if overall >= 50 else "\033[91m"
        print(f"    {tactic:<30} {color}{bar}{RESET_COLOR} {overall:5.1f} [{grade}] P:{prev:.0f} D:{det:.0f}")
    print()


def cmd_compare(args):
    """Compare two simulation runs."""
    with open(args.baseline, "r") as f:
        baseline_results = json.load(f)
    with open(args.current, "r") as f:
        current_results = json.load(f)

    scorer = ScoreEngine()
    score_a = scorer.compute_score(baseline_results)
    score_b = scorer.compute_score(current_results)

    tracker = TrendTracker()
    comparison = tracker.compare_profiles(baseline_results, score_a, current_results, score_b)

    print(f"\n{'═' * 70}")
    print(f"  COMPARISON REPORT")
    print(f"{'═' * 70}")
    print(f"  {'Metric':<25} {'Baseline':<15} {'Current':<15} {'Delta':<10}")
    print(f"  {'─' * 25} {'─' * 15} {'─' * 15} {'─' * 10}")

    pa = comparison["profile_a"]
    pb = comparison["profile_b"]
    delta = comparison["delta"]

    for metric in ["overall_score", "prevention_score", "detection_score"]:
        va = pa.get(metric, 0) or 0
        vb = pb.get(metric, 0) or 0
        d = delta.get(metric, 0) or 0
        d_str = f"+{d:.1f}" if d > 0 else f"{d:.1f}"
        color = "\033[92m" if d > 0 else "\033[91m" if d < 0 else "\033[0m"
        label = metric.replace("_", " ").title()
        print(f"  {label:<25} {va:<15.1f} {vb:<15.1f} {color}{d_str}{RESET_COLOR}")

    print(f"\n  Profile A: {pa.get('name', 'Unknown')} (Grade: {pa.get('grade')})")
    print(f"  Profile B: {pb.get('name', 'Unknown')} (Grade: {pb.get('grade')})")
    print()


def cmd_remediate(args):
    """Generate remediation recommendations."""
    with open(args.results, "r") as f:
        results = json.load(f)

    analyzer = GapAnalyzer()
    gap_analysis = analyzer.analyze(results)
    profile_vendors = results.get("profile", {}).get("vendors", {})

    vendor_focus = None
    if hasattr(args, "vendor_focus") and args.vendor_focus:
        vendor_focus = [v.strip() for v in args.vendor_focus.split(",")]

    engine = RemediationEngine()
    recs = engine.generate_recommendations(
        gap_analysis=gap_analysis,
        profile_vendors=profile_vendors,
        vendor_focus=vendor_focus,
        top_n=args.top or 20,
    )

    print(f"\n{'═' * 70}")
    print(f"  REMEDIATION RECOMMENDATIONS ({len(recs)})")
    print(f"  Profile: {results.get('profile', {}).get('name', 'Unknown')}")
    if vendor_focus:
        print(f"  Vendor Focus: {', '.join(vendor_focus)}")
    print(f"{'═' * 70}\n")

    for i, rec in enumerate(recs, 1):
        color = severity_color(rec.get("severity", "medium"))
        print(f"  #{i}. [{color}{rec.get('severity', '').upper()}{RESET_COLOR}] {rec.get('attack_name')}")
        print(f"       Technique: {rec.get('mitre_technique')} | Tactic: {rec.get('tactic')} | Effort: {rec.get('estimated_effort')}")

        if rec.get("immediate_actions"):
            for action in rec["immediate_actions"]:
                print(f"       ↳ {action}")

        vendor_recs = rec.get("vendor_specific_recommendations", {})
        for vendor, guidance in list(vendor_recs.items())[:3]:
            print(f"       [{vendor}] {guidance[:100]}...")
        print()


def cmd_report(args):
    """Generate HTML or JSON report."""
    with open(args.results, "r") as f:
        results = json.load(f)

    generator = ReportGenerator()
    vendor_focus = None
    if hasattr(args, "vendor_focus") and args.vendor_focus:
        vendor_focus = [v.strip() for v in args.vendor_focus.split(",")]

    output_dir = args.output or "./report/"
    out_path = generator.generate_report(
        simulation_results=results,
        report_type=args.type or "full",
        output_format=args.format or "html",
        output_dir=output_dir,
        vendor_focus=vendor_focus,
    )
    print(f"[+] Report generated: {out_path}")


def cmd_demo(args):
    """Run a complete demo simulation with all profiles and display results."""
    print_banner()
    print("=" * 70)
    print("  BreachSim Demo — Running simulations across all built-in profiles")
    print("=" * 70)

    library = ThreatLibrary()
    stats = library.get_attack_stats()
    print(f"\n[*] Threat Library: {stats['total_attacks']} attacks | {stats['total_tactics']} tactics\n")

    profiles = ControlProfile.list_profiles()
    print(f"[*] Available profiles: {', '.join(profiles)}")
    print()

    scorer = ScoreEngine()
    engine = SimulationEngine(library=library, seed=42)

    demo_results = {}
    for profile_name in sorted(profiles):
        profile = ControlProfile.from_name(profile_name)
        results = engine.run_simulation(profile=profile)
        score = scorer.compute_score(results)
        overall = score.get("overall_score", 0)
        grade = score.get("grade", "F")
        posture = score.get("posture", "")
        missed = score.get("attack_counts", {}).get("missed", 0)
        total = score.get("attack_counts", {}).get("total", 0)

        color = "\033[92m" if overall >= 75 else "\033[93m" if overall >= 55 else "\033[91m"
        bar = "█" * int(overall / 5) + "░" * (20 - int(overall / 5))
        print(f"  {profile.name:<25} {color}{bar}{RESET_COLOR} {overall:5.1f}/100 [{grade}] {posture}  (✗ {missed}/{total})")
        demo_results[profile_name] = (results, score)

    # Run all scenarios on enterprise_advanced
    print(f"\n{'─' * 70}")
    print("  Running all scenarios against Enterprise Advanced profile...")
    print(f"{'─' * 70}")

    adv_profile = ControlProfile.from_name("enterprise_advanced")
    runner = ScenarioRunner(library=library, seed=42)
    scenarios = library.list_scenarios()

    for scenario_name in sorted(scenarios):
        try:
            result = runner.run_scenario(scenario_name, adv_profile)
            outcome = result["outcome"]
            color = "\033[92m" if outcome == "BLOCKED" else "\033[93m" if outcome == "PARTIAL_COMPROMISE" else "\033[91m"
            stages_missed = result["stages_missed"]
            stages_total = result["stages_total"]
            print(f"  {result['scenario_name']:<35} {color}{outcome:<22}{RESET_COLOR} Stages missed: {stages_missed}/{stages_total}")
        except Exception as e:
            print(f"  {scenario_name:<35} ERROR: {e}")

    # Show ATT&CK coverage for advanced profile
    print(f"\n{'─' * 70}")
    print("  MITRE ATT&CK Coverage Matrix (Enterprise Advanced)")
    print(f"{'─' * 70}")
    adv_results, _ = demo_results.get("enterprise_advanced", (None, None))
    if adv_results:
        mapper = MitreMapper()
        print(mapper.render_text_matrix(adv_results))

    # Basic vs Advanced comparison
    basic_results, basic_score = demo_results.get("enterprise_basic", (None, None))
    adv_results2, adv_score = demo_results.get("enterprise_advanced", (None, None))
    if basic_score and adv_score:
        print(f"\n{'─' * 70}")
        print("  PROFILE COMPARISON: Basic vs Advanced Enterprise")
        print(f"{'─' * 70}")
        for metric in ["overall_score", "prevention_score", "detection_score"]:
            basic_val = basic_score.get(metric, 0) or 0
            adv_val = adv_score.get(metric, 0) or 0
            delta = adv_val - basic_val
            label = metric.replace("_", " ").title()
            print(f"  {label:<25} Basic: {basic_val:5.1f}  →  Advanced: {adv_val:5.1f}  (+{delta:.1f} pts)")
        print()

    print("\n[+] Demo complete. For full reports, run:")
    print("      python -m breachsim simulate --profile enterprise_advanced --output ./results/")
    print("      python -m breachsim report --results ./results/simulation_ENT-ADV.json --format html --type full")
    print()


def main():
    parser = argparse.ArgumentParser(
        prog="breachsim",
        description="BreachSim — Breach and Attack Simulation Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  simulate    Run attack simulations against a control profile
  scenario    Run a named attack scenario (kill chain)
  gaps        Analyze and display security gaps
  coverage    Display MITRE ATT&CK coverage matrix
  score       Show security posture scores
  compare     Compare two simulation runs
  remediate   Generate vendor-specific remediation recommendations
  report      Generate HTML or JSON report
  demo        Run a complete demonstration
        """
    )
    subparsers = parser.add_subparsers(dest="command")

    # simulate
    p_sim = subparsers.add_parser("simulate", help="Run attack simulations")
    p_sim.add_argument("--profile", required=True, help="Profile name or path (e.g., enterprise_advanced)")
    p_sim.add_argument("--output", default="./results/", help="Output directory")
    p_sim.add_argument("--tactics", help="Comma-separated tactic IDs to filter (e.g., TA0001,TA0002)")
    p_sim.add_argument("--verbose", action="store_true", help="Verbose output")
    p_sim.add_argument("--seed", type=int, default=42, help="RNG seed for reproducibility")

    # scenario
    p_scn = subparsers.add_parser("scenario", help="Run an attack scenario")
    p_scn.add_argument("--name", required=True, help="Scenario name (e.g., ransomware_campaign)")
    p_scn.add_argument("--profile", required=True, help="Profile name or path")
    p_scn.add_argument("--output", default="./results/", help="Output directory")
    p_scn.add_argument("--seed", type=int, default=42)

    # gaps
    p_gaps = subparsers.add_parser("gaps", help="Show gap analysis")
    p_gaps.add_argument("--results", required=True, help="Path to simulation results JSON")
    p_gaps.add_argument("--top", type=int, default=20, help="Number of top gaps to show")

    # coverage
    p_cov = subparsers.add_parser("coverage", help="Show MITRE ATT&CK coverage matrix")
    p_cov.add_argument("--results", required=True, help="Path to simulation results JSON")

    # score
    p_score = subparsers.add_parser("score", help="Show security posture scores")
    p_score.add_argument("--results", required=True, help="Path to simulation results JSON")

    # compare
    p_cmp = subparsers.add_parser("compare", help="Compare two simulation runs")
    p_cmp.add_argument("--baseline", required=True, help="Baseline results JSON")
    p_cmp.add_argument("--current", required=True, help="Current results JSON")

    # remediate
    p_rem = subparsers.add_parser("remediate", help="Generate remediation recommendations")
    p_rem.add_argument("--results", required=True, help="Path to simulation results JSON")
    p_rem.add_argument("--vendor-focus", dest="vendor_focus", help="Comma-separated vendor names to focus on")
    p_rem.add_argument("--top", type=int, default=20, help="Number of gaps to remediate")

    # report
    p_rep = subparsers.add_parser("report", help="Generate HTML/JSON report")
    p_rep.add_argument("--results", required=True, help="Path to simulation results JSON")
    p_rep.add_argument("--format", choices=["html", "json"], default="html")
    p_rep.add_argument("--type", choices=["full", "executive"], default="full")
    p_rep.add_argument("--output", default="./report/", help="Output directory")
    p_rep.add_argument("--vendor-focus", dest="vendor_focus", help="Comma-separated vendor names")

    # demo
    p_demo = subparsers.add_parser("demo", help="Run a complete demonstration")

    args = parser.parse_args()

    if args.command == "simulate":
        cmd_simulate(args)
    elif args.command == "scenario":
        cmd_scenario(args)
    elif args.command == "gaps":
        cmd_gaps(args)
    elif args.command == "coverage":
        cmd_coverage(args)
    elif args.command == "score":
        cmd_score(args)
    elif args.command == "compare":
        cmd_compare(args)
    elif args.command == "remediate":
        cmd_remediate(args)
    elif args.command == "report":
        cmd_report(args)
    elif args.command == "demo":
        cmd_demo(args)
    else:
        print_banner()
        parser.print_help()


if __name__ == "__main__":
    main()
