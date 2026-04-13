"""TCP monitor — Polls ESTABLISHED connections and resolves remote endpoints to processes."""

import ipaddress
import socket
import time

import psutil

DEDUP_TTL = 300  # 5 minutes

PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def _is_private(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return any(addr in net for net in PRIVATE_NETS)


class TCPMonitor:
    def __init__(self, emit_event, poll_interval=5, dedup_ttl=DEDUP_TTL):
        self.emit_event = emit_event
        self.poll_interval = poll_interval
        self.dedup_ttl = dedup_ttl
        self._dedup = {}  # (pid, ip, port) -> expiry
        self._rdns = {}   # ip -> hostname

    def _reverse_dns(self, ip):
        if ip not in self._rdns:
            try:
                self._rdns[ip], _, _ = socket.gethostbyaddr(ip)
            except (socket.herror, socket.gaierror, OSError):
                self._rdns[ip] = ip
        return self._rdns[ip]

    def _process_info(self, pid):
        if pid is None:
            return {}
        try:
            p = psutil.Process(pid)
            return {
                "pid": pid,
                "process_name": p.name(),
                "username": p.username(),
                "exe": p.exe(),
                "cmdline": " ".join(p.cmdline()) if p.cmdline() else "",
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return {"pid": pid}

    def _should_emit(self, key, now):
        if key in self._dedup and self._dedup[key] > now:
            return False
        self._dedup[key] = now + self.dedup_ttl
        return True

    def _evict(self, now):
        self._dedup = {k: v for k, v in self._dedup.items() if v > now}

    def poll(self):
        now = time.time()
        self._evict(now)

        try:
            conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            return

        for conn in conns:
            if conn.status != "ESTABLISHED" or conn.raddr is None:
                continue

            rip = conn.raddr.ip
            rport = conn.raddr.port

            if _is_private(rip):
                continue

            key = (conn.pid, rip, rport)
            if not self._should_emit(key, now):
                continue

            self.emit_event({
                "type": "tcp_connection",
                "timestamp": now,
                "remote_ip": rip,
                "remote_port": rport,
                "hostname": self._reverse_dns(rip),
                **self._process_info(conn.pid),
            })

    def start(self):
        while True:
            self.poll()
            time.sleep(self.poll_interval)