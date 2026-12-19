"""MITRE ATT&CK tactic and technique mapping for VoidTrace attack types.

Every detected alert maps to a real MITRE ATT&CK Enterprise tactic and technique
so analysts can immediately understand the adversary's stage in the kill chain.
"""

from app.models import MitreMapping

MITRE_MAPPINGS: dict[str, MitreMapping] = {
    "brute_force": MitreMapping(
        tactic="Credential Access",
        technique_id="T1110",
        technique_name="Brute Force",
    ),
    "port_scan": MitreMapping(
        tactic="Discovery",
        technique_id="T1046",
        technique_name="Network Service Discovery",
    ),
    "dos_flood": MitreMapping(
        tactic="Impact",
        technique_id="T1498",
        technique_name="Network Denial of Service",
    ),
    "data_exfil": MitreMapping(
        tactic="Exfiltration",
        technique_id="T1048",
        technique_name="Exfiltration Over Alternative Protocol",
    ),
    "web_attack": MitreMapping(
        tactic="Initial Access",
        technique_id="T1190",
        technique_name="Exploit Public-Facing Application",
    ),
    "dns_tunneling": MitreMapping(
        tactic="Command and Control",
        technique_id="T1071.004",
        technique_name="Application Layer Protocol: DNS",
    ),
    "c2_beaconing": MitreMapping(
        tactic="Command and Control",
        technique_id="T1071",
        technique_name="Application Layer Protocol: Beaconing",
    ),
    "anomaly": MitreMapping(
        tactic="Discovery",
        technique_id="T1046",
        technique_name="Anomalous Network Behavior",
    ),
}

DEFAULT_MITRE = MitreMapping(
    tactic="Unknown",
    technique_id="T0000",
    technique_name="Unclassified Suspicious Activity",
)


def get_mitre_mapping(attack_type: str) -> MitreMapping:
    """Return the MITRE ATT&CK mapping for a given attack type."""
    return MITRE_MAPPINGS.get(attack_type, DEFAULT_MITRE)
