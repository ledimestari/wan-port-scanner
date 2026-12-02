# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Anders Homm
"""TCP connect scanner for wan-port-scanner. Python standard library only."""

import errno
import socket
import time
from concurrent.futures import ThreadPoolExecutor

# Ports commonly exposed by home networks, routers and self-hosted services.
COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 119, 123, 135, 137, 139,
    143, 161, 179, 389, 443, 445, 465, 500, 514, 515, 548, 554, 587, 631,
    636, 873, 990, 993, 995, 1080, 1194, 1433, 1521, 1723, 1883, 1900, 2049,
    2082, 2083, 2181, 2375, 2376, 3000, 3128, 3306, 3389, 3478, 4443, 5000,
    5001, 5060, 5222, 5353, 5432, 5601, 5672, 5900, 5901, 6379, 6443, 6881,
    7000, 7443, 8000, 8006, 8008, 8080, 8081, 8083, 8086, 8088, 8090, 8096,
    8123, 8181, 8200, 8384, 8443, 8448, 8888, 8920, 9000, 9001, 9090, 9091,
    9100, 9200, 9443, 10000, 11211, 19999, 25565, 27017, 32400,
]

BANNER_TIMEOUT = 2.0
BANNER_BYTES = 1024


def parse_ports(spec):
    """Turn 'common', 'all' or '22,80,8000-8100' into a sorted list of ports."""
    spec = spec.strip().lower()
    if spec == "common":
        return sorted(set(COMMON_PORTS))
    if spec == "all":
        return list(range(1, 65536))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start = int(start_text)
            end = int(end_text)
            if start > end:
                raise ValueError("bad port range: " + part)
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    valid = sorted(p for p in ports if 1 <= p <= 65535)
    if not valid:
        raise ValueError("no valid ports in: " + spec)
    return valid


def resolve(host, family):
    """Resolve a hostname or literal IP for one address family."""
    infos = socket.getaddrinfo(host, None, family, socket.SOCK_STREAM)
    return infos[0][4][0]


def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


def summarize_banner(data):
    text = data.decode("utf-8", "replace")
    lines = []
    for raw in text.splitlines():
        cleaned = "".join(ch for ch in raw if ch.isprintable()).strip()
        if cleaned:
            lines.append(cleaned)
    if not lines:
        return ""
    first = lines[0]
    if first.startswith("HTTP/"):
        for line in lines[1:]:
            if line.lower().startswith("server:"):
                return (first + " | " + line)[:160]
    return first[:160]


def grab_banner(sock):
    """Read what the service says first; if it stays quiet, try an HTTP HEAD."""
    sock.settimeout(BANNER_TIMEOUT)
    data = b""
    try:
        data = sock.recv(BANNER_BYTES)
    except OSError:
        data = b""
    if not data:
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(BANNER_BYTES)
        except OSError:
            data = b""
    return summarize_banner(data)


def probe(address, family, port, timeout, want_banner):
    """Returns (state, port, banner). State is open, closed or filtered."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        try:
            code = sock.connect_ex((address, port))
        except OSError as exc:
            code = exc.errno
            if code is None:
                code = errno.ETIMEDOUT
        if code != 0:
            if code == errno.ECONNREFUSED:
                return ("closed", port, "")
            return ("filtered", port, "")
        banner = ""
        if want_banner:
            banner = grab_banner(sock)
        return ("open", port, banner)
    finally:
        sock.close()


def scan(address, family, ports, timeout, workers, banners):
    started = time.time()
    counts = {"open": 0, "closed": 0, "filtered": 0}
    open_ports = []

    def task(port):
        return probe(address, family, port, timeout, banners)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for state, port, banner in pool.map(task, ports):
            counts[state] += 1
            if state == "open":
                open_ports.append({
                    "port": port,
                    "service": service_name(port),
                    "banner": banner,
                })
    return {
        "address": address,
        "ports_scanned": len(ports),
        "duration_s": round(time.time() - started, 1),
        "counts": counts,
        "open": open_ports,
    }
