"""
BreachSim Threat Library
Manages loading and querying attack simulations organized by MITRE ATT&CK tactics.
"""

import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Any


class ThreatLibrary:
    """
    Manages the complete library of attack simulations.
    Loads all threat JSON files organized by MITRE ATT&CK tactic.
    """

    TACTIC_FILES = [
        "initial_access",
        "execution",
        "persistence",
        "privilege_escalation",
        "defense_evasion",
        "credential_access",
        "discovery",
        "lateral_movement",
        "collection",
        "exfiltration",
        "command_and_control",
        "impact",
    ]

    TACTIC_ORDER = {
        "TA0001": "Initial Access",
        "TA0002": "Execution",
        "TA0003": "Persistence",
        "TA0004": "Privilege Escalation",
        "TA0005": "Defense Evasion",
        "TA0006": "Credential Access",
        "TA0007": "Discovery",
        "TA0008": "Lateral Movement",
        "TA0009": "Collection",
        "TA0010": "Exfiltration",
        "TA0011": "Command and Control",
        "TA0040": "Impact",
    }

    def __init__(self, threats_dir: Optional[str] = None):
        """Initialize and load all threat definitions."""
        if threats_dir is None:
            threats_dir = os.path.join(os.path.dirname(__file__), "threats")
        self.threats_dir = Path(threats_dir)
        self._attacks: Dict[str, Dict] = {}
        self._tactics: Dict[str, List[Dict]] = {}
        self._load_all()

    def _load_all(self):
        """Load all tactic JSON files from the threats directory."""
        for tactic_file in self.TACTIC_FILES:
            path = self.threats_dir / f"{tactic_file}.json"
            if path.exists():
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                tactic_id = data["tactic_id"]
                attacks = data.get("attacks", [])
                self._tactics[tactic_id] = attacks
                for attack in attacks:
                    attack["_tactic"] = data["tactic"]
                    attack["_tactic_id"] = tactic_id
                    self._attacks[attack["id"]] = attack

    def get_all_attacks(self) -> List[Dict]:
        """Return all attacks across all tactics."""
        return list(self._attacks.values())

    def get_attack_by_id(self, attack_id: str) -> Optional[Dict]:
        """Return a single attack by its BreachSim ID."""
        return self._attacks.get(attack_id)

    def get_attacks_by_tactic(self, tactic_id: str) -> List[Dict]:
        """Return all attacks for a given MITRE tactic ID."""
        return self._tactics.get(tactic_id, [])

    def get_attacks_by_severity(self, severity: str) -> List[Dict]:
        """Return attacks filtered by severity (critical/high/medium/low)."""
        severity = severity.lower()
        return [a for a in self._attacks.values() if a.get("severity") == severity]

    def get_attacks_by_vector(self, attack_vector: str) -> List[Dict]:
        """Return attacks filtered by attack vector."""
        return [a for a in self._attacks.values() if a.get("attack_vector") == attack_vector]

    def get_attack_stats(self) -> Dict:
        """Return summary statistics for the library."""
        by_tactic = {}
        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        by_vector: Dict[str, int] = {}

        for attack in self._attacks.values():
            tactic = attack.get("_tactic", "Unknown")
            by_tactic[tactic] = by_tactic.get(tactic, 0) + 1
            sev = attack.get("severity", "medium")
            by_severity[sev] = by_severity.get(sev, 0) + 1
            vec = attack.get("attack_vector", "unknown")
            by_vector[vec] = by_vector.get(vec, 0) + 1

        return {
            "total_attacks": len(self._attacks),
            "total_tactics": len(self._tactics),
            "by_tactic": by_tactic,
            "by_severity": by_severity,
            "by_vector": by_vector,
        }

    def load_scenario(self, scenario_name: str) -> Optional[Dict]:
        """Load an attack scenario by name from the scenarios directory."""
        scenarios_dir = os.path.join(os.path.dirname(__file__), "scenarios")
        # Normalize name: replace spaces with underscores, lowercase
        filename = scenario_name.lower().replace(" ", "_").replace("-", "_") + ".json"
        path = Path(scenarios_dir) / filename
        if path.exists():
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        return None

    def list_scenarios(self) -> List[str]:
        """Return list of available scenario names."""
        scenarios_dir = Path(os.path.join(os.path.dirname(__file__), "scenarios"))
        return [p.stem for p in scenarios_dir.glob("*.json")]

    def search_attacks(self, query: str) -> List[Dict]:
        """Search attacks by name, technique, or description."""
        query_lower = query.lower()
        results = []
        for attack in self._attacks.values():
            if (
                query_lower in attack.get("name", "").lower()
                or query_lower in attack.get("mitre_technique", "").lower()
                or query_lower in attack.get("description", "").lower()
                or query_lower in attack.get("_tactic", "").lower()
            ):
                results.append(attack)
        return results
