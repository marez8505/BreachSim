"""
BreachSim Security Control Profile
Loads and manages security control configurations that define what security
products are deployed and their effectiveness.
"""

import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Any


class ControlProfile:
    """
    Represents an organization's deployed security control stack.
    Loads from a profile JSON file and provides a unified interface
    for querying control capabilities.
    """

    # Canonical control types recognized by the simulation engine
    CONTROL_TYPES = ["firewall", "siem", "edr", "email_gateway", "waf", "ndr", "endpoint_av"]

    def __init__(self, profile_path: Optional[str] = None, profile_data: Optional[Dict] = None):
        """
        Initialize from a JSON file path or raw dict.
        One of profile_path or profile_data must be provided.
        """
        if profile_data:
            self._data = profile_data
        elif profile_path:
            with open(profile_path, "r", encoding="utf-8") as f:
                self._data = json.load(f)
        else:
            raise ValueError("Either profile_path or profile_data must be provided")

        self.name = self._data.get("profile_name", "Unknown Profile")
        self.profile_id = self._data.get("profile_id", "UNKNOWN")
        self.description = self._data.get("description", "")
        self.controls = self._data.get("controls", {})

    @classmethod
    def from_name(cls, name: str) -> "ControlProfile":
        """Load a built-in profile by name (e.g., 'enterprise_advanced')."""
        profiles_dir = Path(os.path.dirname(__file__)) / "profiles"
        filename = name.lower().replace(" ", "_").replace("-", "_") + ".json"
        path = profiles_dir / filename
        if not path.exists():
            # Also try exact match
            path = profiles_dir / (name + ".json")
        if not path.exists():
            raise FileNotFoundError(f"Profile '{name}' not found in {profiles_dir}")
        return cls(profile_path=str(path))

    @classmethod
    def list_profiles(cls) -> List[str]:
        """Return list of available built-in profile names."""
        profiles_dir = Path(os.path.dirname(__file__)) / "profiles"
        return [p.stem for p in profiles_dir.glob("*.json")]

    def has_control(self, control_type: str) -> bool:
        """Check if a given control type is deployed (non-null)."""
        return self.controls.get(control_type) is not None

    def get_control(self, control_type: str) -> Optional[Dict]:
        """Return the full control configuration dict, or None if not deployed."""
        return self.controls.get(control_type)

    def get_vendor(self, control_type: str) -> Optional[str]:
        """Return the vendor name for a given control type."""
        ctrl = self.get_control(control_type)
        return ctrl.get("vendor") if ctrl else None

    def get_effectiveness_modifier(self, control_type: str) -> float:
        """Return the effectiveness modifier (0.0-1.0) for a control."""
        ctrl = self.get_control(control_type)
        if not ctrl:
            return 0.0
        return float(ctrl.get("effectiveness_modifier", 0.5))

    def has_capability(self, control_type: str, capability: str) -> bool:
        """Check if a deployed control has a specific capability enabled."""
        ctrl = self.get_control(control_type)
        if not ctrl:
            return False
        enabled = ctrl.get("enabled_features") or ctrl.get("capabilities") or []
        return capability in enabled

    def get_deployed_controls(self) -> List[str]:
        """Return list of control types that are deployed."""
        return [c for c in self.CONTROL_TYPES if self.has_control(c)]

    def get_all_vendors(self) -> Dict[str, str]:
        """Return dict of control_type -> vendor for all deployed controls."""
        result = {}
        for c in self.CONTROL_TYPES:
            vendor = self.get_vendor(c)
            if vendor:
                result[c] = vendor
        return result

    def to_dict(self) -> Dict:
        """Return the raw profile data dict."""
        return self._data.copy()

    def summary(self) -> str:
        """Return a human-readable one-line summary."""
        deployed = self.get_deployed_controls()
        vendors = [f"{c}={self.get_vendor(c)}" for c in deployed]
        return f"{self.name} | Controls: {', '.join(vendors)}"
