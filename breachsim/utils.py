"""
BreachSim Utilities
Shared helper functions used across the platform.
"""

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


def load_json(path: str) -> Dict:
    """Load and parse a JSON file."""
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(data: Any, path: str, indent: int = 2) -> str:
    """Save data as JSON to path. Creates parent directories. Returns path."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=indent)
    return str(p)


def find_profile_path(name_or_path: str) -> str:
    """
    Resolve a profile path from a name or file path.
    Searches built-in profiles directory if not found as a direct path.
    """
    p = Path(name_or_path)
    if p.exists():
        return str(p)

    # Try built-in profiles directory
    built_in = Path(__file__).parent / "controls" / "profiles"
    normalized = name_or_path.lower().replace(" ", "_").replace("-", "_")
    for suffix in (".json", ""):
        candidate = built_in / (normalized + suffix)
        if candidate.exists():
            return str(candidate)
        candidate = built_in / (name_or_path + ".json")
        if candidate.exists():
            return str(candidate)

    raise FileNotFoundError(f"Profile not found: {name_or_path}")


def print_banner():
    """Print the BreachSim ASCII banner."""
    banner = r"""
  ____                      _     ____  _
 | __ ) _ __ ___  __ _  ___| |__ / ___|(_)_ __ ___
 |  _ \| '__/ _ \/ _` |/ __| '_ \\___ \| | '_ ` _ \
 | |_) | | |  __/ (_| | (__| | | |___) | | | | | | |
 |____/|_|  \___|\__,_|\___|_| |_|____/|_|_| |_| |_|

  Breach and Attack Simulation Platform  v1.0.0
  Author: Edward Marez | License: MIT
  Modeled after Picus Security Control Validation
    """
    print(banner)


def format_score_summary(score_data: Dict) -> str:
    """Format a score dict into a human-readable summary string."""
    lines = [
        f"  Overall Score:     {score_data.get('overall_score', 0):5.1f} / 100  [{score_data.get('grade', '?')}]  {score_data.get('posture', '')}",
        f"  Prevention Score:  {score_data.get('prevention_score', 0):5.1f} / 100",
        f"  Detection Score:   {score_data.get('detection_score', 0):5.1f} / 100",
    ]
    counts = score_data.get("attack_counts", {})
    if counts:
        lines.append(
            f"  Attacks:  Total={counts.get('total', 0)}  "
            f"Prevented={counts.get('prevented', 0)}  "
            f"Detected={counts.get('detected', 0)}  "
            f"Missed={counts.get('missed', 0)}"
        )
    return "\n".join(lines)


def severity_color(severity: str) -> str:
    """Return ANSI color code for a severity level (for terminal output)."""
    colors = {
        "critical": "\033[91m",   # Red
        "high": "\033[93m",        # Yellow
        "medium": "\033[94m",      # Blue
        "low": "\033[92m",         # Green
    }
    return colors.get(severity.lower(), "\033[0m")


RESET_COLOR = "\033[0m"
