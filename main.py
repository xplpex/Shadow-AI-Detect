"""Shadow AI Detector — main entry point."""

import os
import signal
import sys
import threading

from dotenv import load_dotenv

from src.dns_monitor import DNSMonitor
from src.tcp_monitor import TCPMonitor
from src.ollama_analyzer import enrich_event, warmup
from src.logger import log_event

load_dotenv()


def handle_event(event):
    """Pipeline: enrich with Ollama, then log."""
    enrich_event(event)
    log_event(event)


def main():
    print("Shadow AI Detector starting...", file=sys.stderr, flush=True)

    # Warm up Ollama connection and model
    print("Warming up Ollama...", file=sys.stderr, flush=True)
    warmup()
    print("Ollama ready.", file=sys.stderr, flush=True)

    # DNS monitor (needs root for sniffing)
    dns_iface = os.getenv("DNS_INTERFACE") or None
    dns = DNSMonitor(emit_event=handle_event, interface=dns_iface)
    dns_thread = threading.Thread(target=dns.start, daemon=True, name="dns-monitor")

    # TCP monitor
    tcp = TCPMonitor(emit_event=handle_event)
    tcp_thread = threading.Thread(target=tcp.start, daemon=True, name="tcp-monitor")

    dns_thread.start()
    tcp_thread.start()

    print("Monitors running. Press Ctrl+C to stop.", file=sys.stderr, flush=True)

    # Block main thread until signalled
    stop = threading.Event()

    def _shutdown(signum, frame):
        stop.set()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)
    stop.wait()


if __name__ == "__main__":
    main()