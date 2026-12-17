"""MITRE ATT&CK names and numbers.

ATT&CK renumbers techniques (T1562.002 became T1685.001), so a rule and a label can mean the same
thing with different numbers. ``attack.json`` holds MITRE's own "revoked by" records (v20.1).
(c) The MITRE Corporation. Reproduced with permission under the ATT&CK terms of use.
"""

import json
from importlib.resources import files

_DATA = json.loads((files("logavci") / "attack.json").read_text(encoding="utf-8"))
NAMES: dict[str, str] = _DATA["names"]

# Matrix order, plus the name used before v19 ("defense-evasion").
TACTICS = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource development",
    "initial-access": "Initial access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege escalation",
    "defense-evasion": "Defense evasion",
    "stealth": "Stealth",
    "defense-impairment": "Defense impairment",
    "credential-access": "Credential access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral movement",
    "collection": "Collection",
    "command-and-control": "Command and control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def current(technique: str) -> str:
    """The number MITRE uses today."""
    return _DATA["renamed"].get(technique, technique)
