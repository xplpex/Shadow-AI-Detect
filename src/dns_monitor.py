"""DNS monitor — Sniffs UDP/53 and flags queries to AI service domains."""

import json
import time
from pathlib import Path

from scapy.all import DNS, IP, IPv6, sniff

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "ai_endpoints.json"


def load_ai_domains(path=CONFIG_PATH):
    with open(path) as f:
        return set(json.load(f)["ai_domains"])


def _suffix_match(qname, ai_domains):
    """Return the matching AI domain if qname ends with it, else None."""
    for domain in ai_domains:
        if qname == domain or qname.endswith("." + domain):
            return domain
    return None


class DNSMonitor:
    def __init__(self, emit_event, interface=None, ai_domains_path=None):
        self.emit_event = emit_event
        self.ai_domains = load_ai_domains(ai_domains_path or CONFIG_PATH)
        self.interface = interface

    def _on_packet(self, pkt):
        if not pkt.haslayer(DNS):
            return
        dns = pkt[DNS]
        if dns.qr != 0 or dns.qd is None:
            return

        qname = dns.qd.qname
        if isinstance(qname, bytes):
            qname = qname.decode(errors="replace")
        qname = qname.rstrip(".")

        matched = _suffix_match(qname, self.ai_domains)
        if matched is None:
            return

        src_ip = None
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
        elif pkt.haslayer(IPv6):
            src_ip = pkt[IPv6].src

        self.emit_event({
            "type": "dns_query",
            "timestamp": time.time(),
            "domain": qname,
            "matched_rule": matched,
            "qtype": dns.qtype,
            "source_ip": src_ip,
        })

    def start(self):
        sniff(
            iface=self.interface,
            filter="udp port 53",
            prn=self._on_packet,
            store=False,
        )