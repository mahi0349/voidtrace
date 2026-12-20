"""Offline synthetic Threat-Intelligence enrichment for VoidTrace.

SAFETY:
- 100% local, deterministic, offline lookup — makes zero external API calls.
- All ASN, organization, country, and reputation tags are synthetic placeholders
  mapped deterministically from RFC 1918 private and RFC 5737 TEST-NET IP ranges.
"""

import hashlib
import ipaddress

_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

_ATTACKER_PROFILES = [
    {"asn": "AS64512", "org": "TorRelay-Sim Exit Node", "country": "NL", "reputation": "malicious", "badge": "TOR Exit", "confidence": 92},
    {"asn": "AS64513", "org": "MassScan Research Net (Sim)", "country": "DE", "reputation": "suspicious", "badge": "Known Scanner", "confidence": 85},
    {"asn": "AS64514", "org": "Bulletproof Hosting Sim LLC", "country": "RU", "reputation": "malicious", "badge": "Bulletproof Host", "confidence": 90},
    {"asn": "AS64515", "org": "Botnet C2 Sinkhole Sim", "country": "CN", "reputation": "malicious", "badge": "C2 Infra", "confidence": 88},
    {"asn": "AS64516", "org": "AnonVPN Tunnel Sim", "country": "RO", "reputation": "suspicious", "badge": "VPN Proxy", "confidence": 74},
    {"asn": "AS64517", "org": "CloudVPS Compute Sim", "country": "US", "reputation": "suspicious", "badge": "Cloud Host", "confidence": 68},
]

_EXTERNAL_NORMAL_PROFILES = [
    {"asn": "AS64496", "org": "Example CDN Edge (Sim)", "country": "US", "reputation": "neutral", "badge": "Cloud Host", "confidence": 40},
    {"asn": "AS64497", "org": "Partner SaaS Gateway (Sim)", "country": "IE", "reputation": "neutral", "badge": "SaaS Endpoint", "confidence": 42},
    {"asn": "AS64498", "org": "External Archive Host (Sim)", "country": "SG", "reputation": "suspicious", "badge": "Unknown External", "confidence": 55},
]


def _is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIVATE_NETS)
    except ValueError:
        return False


def enrich_ip(ip: str) -> dict:
    """Return synthetic offline threat-intel metadata for any IPv4/IPv6 address."""
    clean = (ip or "").strip()
    if _is_internal(clean):
        return {
            "ip": clean,
            "is_internal": True,
            "asn": "AS65001",
            "org": "Internal Corporate LAN (Sim)",
            "country": "LOCAL",
            "reputation": "internal",
            "badge": "Internal Asset",
            "confidence": 100,
            "synthetic": True,
        }

    digest = int(hashlib.sha256(clean.encode("utf-8")).hexdigest()[:8], 16)
    if clean.startswith("203.0.113."):
        profile = _ATTACKER_PROFILES[digest % len(_ATTACKER_PROFILES)]
    else:
        profile = _EXTERNAL_NORMAL_PROFILES[digest % len(_EXTERNAL_NORMAL_PROFILES)]

    return {
        "ip": clean,
        "is_internal": False,
        **profile,
        "synthetic": True,
    }
