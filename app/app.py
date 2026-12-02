#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Anders Homm
"""wan-port-scanner: scans your home WAN address from outside and serves the results.

Runs a scan on a schedule, compares each run with the previous one, keeps a
history, optionally sends a notification on changes, and serves a small web
page plus a JSON API. Python standard library only.
"""

import csv
import io
import json
import os
import signal
import socket
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import scanner

APP_DIR = Path(__file__).resolve().parent


# ---------------------------------------------------------------- config

def env_text(name, default):
    value = os.environ.get(name, "").strip()
    if value == "":
        return default
    return value


def env_int(name, default):
    return int(env_text(name, str(default)))


def env_float(name, default):
    return float(env_text(name, str(default)))


def env_yes(name, default):
    value = os.environ.get(name, "").strip().lower()
    if value == "":
        return default
    return value in ("1", "yes", "true", "on")


def parse_targets(text):
    """'home=my.ddns.net, 203.0.113.7' -> [('home', 'my.ddns.net'), ...]"""
    targets = []
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" in item:
            label, host = item.split("=", 1)
            label = label.strip()
            host = host.strip()
        else:
            label = item
            host = item
        targets.append((label, host))
    return targets


def parse_families(text):
    value = text.replace(" ", "").lower()
    families = []
    if value in ("4", "both", "4,6", "6,4"):
        families.append(("v4", "IPv4", socket.AF_INET))
    if value in ("6", "both", "4,6", "6,4"):
        families.append(("v6", "IPv6", socket.AF_INET6))
    if not families:
        families.append(("v4", "IPv4", socket.AF_INET))
    return families


def parse_expected(text):
    if text.strip() == "":
        return set()
    return set(scanner.parse_ports(text))


CONFIG = {
    "targets": parse_targets(env_text("TARGETS", "")),
    "families": parse_families(env_text("FAMILIES", "4")),
    "ports": env_text("PORTS", "common"),
    "interval_minutes": env_float("INTERVAL_MINUTES", 360),
    "full_scan_hours": env_float("FULL_SCAN_INTERVAL_HOURS", 168),
    "timeout": env_float("TIMEOUT", 1.0),
    "workers": env_int("WORKERS", 200),
    "banners": env_yes("BANNERS", True),
    "expected": parse_expected(env_text("EXPECTED_PORTS", "")),
    "notify_url": env_text("NOTIFY_URL", ""),
    "web_port": env_int("WEB_PORT", 8080),
    "history_keep": env_int("HISTORY_KEEP", 500),
    "data_dir": Path(env_text("DATA_DIR", "/data")),
    "log_level": env_text("LOG_LEVEL", "info").lower(),
    "progress_seconds": env_float("PROGRESS_SECONDS", 30),
}

LATEST_PATH = CONFIG["data_dir"] / "latest.json"
EVENTS_PATH = CONFIG["data_dir"] / "events.jsonl"
HISTORY_DIR = CONFIG["data_dir"] / "history"
LATEST_CSV_PATH = CONFIG["data_dir"] / "latest.csv"
LATEST_TXT_PATH = CONFIG["data_dir"] / "latest.txt"
HISTORY_CSV_PATH = CONFIG["data_dir"] / "history.csv"

CSV_COLUMNS = [
    "scanned_at", "label", "family", "host", "address", "port", "protocol",
    "service", "state", "new", "unexpected", "first_seen", "last_seen", "banner",
]

RUN_LOCK = threading.Lock()
STATUS_LOCK = threading.Lock()
STATUS = {"running": False, "current": "", "last_run": None, "next_run": None, "progress": None}


# --------------------------------------------------------------- helpers

def log(message):
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    print(stamp + " " + message, flush=True)


def debug(message):
    if CONFIG["log_level"] == "debug":
        log("DEBUG " + message)


def duration_text(seconds):
    if seconds is None:
        return "?"
    seconds = int(seconds)
    return "%dh%02dm%02ds" % (seconds // 3600, seconds % 3600 // 60, seconds % 60)


def worst_case_seconds(port_count):
    """Every port silently dropped: each worker waits the full timeout."""
    return port_count * CONFIG["timeout"] / max(CONFIG["workers"], 1)


def check_data_dir():
    """Log loudly if /data is not writable; otherwise a scan runs for an hour
    and then fails when it tries to save."""
    probe_path = CONFIG["data_dir"] / ".write-test"
    try:
        with open(probe_path, "w") as handle:
            handle.write("ok")
        probe_path.unlink()
        return True
    except OSError as exc:
        log("ERROR data dir " + str(CONFIG["data_dir"]) + " is not writable by uid " +
            str(os.getuid()) + ": " + str(exc) +
            ". With a bind mount run: sudo chown 10001 ./wan-port-scanner-data")
        return False


def iso_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def iso_at(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


def set_status(**values):
    with STATUS_LOCK:
        STATUS.update(values)


def get_status():
    with STATUS_LOCK:
        return dict(STATUS)


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def write_json(path, data):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    os.replace(tmp, path)


def append_events(lines):
    if not lines:
        return
    with open(EVENTS_PATH, "a", encoding="utf-8") as handle:
        for line in lines:
            handle.write(json.dumps(line) + "\n")


def read_events(limit):
    try:
        with open(EVENTS_PATH, encoding="utf-8") as handle:
            raw = handle.readlines()
    except OSError:
        return []
    events = []
    for line in raw[-limit:]:
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    events.reverse()
    return events


def prune_history():
    files = sorted(HISTORY_DIR.glob("scan-*.json"))
    extra = len(files) - CONFIG["history_keep"]
    if extra > 0:
        for old in files[:extra]:
            try:
                old.unlink()
            except OSError:
                pass


def notify(text):
    url = CONFIG["notify_url"]
    if not url:
        return
    request = urllib.request.Request(
        url,
        data=text.encode("utf-8"),
        method="POST",
        headers={
            "Title": "wan-port-scanner: changes detected",
            "Content-Type": "text/plain; charset=utf-8",
        },
    )
    try:
        urllib.request.urlopen(request, timeout=15).close()
    except OSError as exc:
        log("notify failed: " + str(exc))


def full_scan_due(last_full):
    hours = CONFIG["full_scan_hours"]
    if hours <= 0:
        return False
    if not last_full:
        return True
    try:
        last = datetime.fromisoformat(last_full).timestamp()
    except ValueError:
        return True
    return time.time() - last >= hours * 3600


def port_list_text(ports):
    return ", ".join(str(p) for p in ports)


# --------------------------------------------------------------- exports

def yes_no(value):
    if value:
        return "yes"
    return "no"


def export_rows(latest):
    """One row per open port per target. State is 'open' when this run saw it,
    'stale' when it was found by an earlier full scan and not rechecked."""
    rows = []
    for key in sorted(latest.get("targets", {})):
        target = latest["targets"][key]
        for item in target.get("open", []):
            if item.get("stale"):
                state = "stale"
            else:
                state = "open"
            rows.append({
                "scanned_at": target.get("scanned_at", ""),
                "label": target.get("label", ""),
                "family": target.get("family", ""),
                "host": target.get("host", ""),
                "address": target.get("address", ""),
                "port": item["port"],
                "protocol": "tcp",
                "service": item.get("service", ""),
                "state": state,
                "new": yes_no(item.get("new")),
                "unexpected": yes_no(item.get("unexpected")),
                "first_seen": item.get("first_seen", ""),
                "last_seen": item.get("last_seen", ""),
                "banner": item.get("banner", ""),
            })
    return rows


def rows_to_csv(rows, with_header):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, lineterminator="\n")
    if with_header:
        writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buffer.getvalue()


def rows_to_txt(rows):
    """Tab separated, no header: label family address port service state"""
    lines = []
    for row in rows:
        service = row["service"]
        if not service:
            service = "-"
        lines.append("\t".join([
            row["label"], row["family"], row["address"], str(row["port"]),
            service, row["state"],
        ]))
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def write_text(path, text):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    os.replace(tmp, path)


def write_exports(latest):
    rows = export_rows(latest)
    write_text(LATEST_CSV_PATH, rows_to_csv(rows, True))
    write_text(LATEST_TXT_PATH, rows_to_txt(rows))
    # history.csv only gets ports this run actually saw, not carried over ones.
    seen = [row for row in rows if row["state"] == "open" and row["scanned_at"] == latest.get("generated")]
    new_file = not HISTORY_CSV_PATH.exists()
    with open(HISTORY_CSV_PATH, "a", encoding="utf-8", newline="") as handle:
        handle.write(rows_to_csv(seen, new_file))


def read_text(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return ""


# ------------------------------------------------------------------ scan

def compare(entry, prev, scanned_set, now):
    """Mark new/unexpected ports, carry over ports this run did not check,
    and return human readable change messages."""
    expected = CONFIG["expected"]
    messages = []
    first_scan = True
    prev_map = {}
    if prev is not None and isinstance(prev.get("open"), list):
        first_scan = False
        for item in prev["open"]:
            prev_map[item["port"]] = item

    current_ports = set()
    for item in entry["open"]:
        port = item["port"]
        current_ports.add(port)
        previous_item = prev_map.get(port)
        if previous_item is not None and previous_item.get("first_seen"):
            item["first_seen"] = previous_item["first_seen"]
        else:
            item["first_seen"] = now
        item["last_seen"] = now
        item["new"] = (not first_scan) and previous_item is None
        if expected:
            item["unexpected"] = port not in expected
        else:
            item["unexpected"] = False
        item["stale"] = False

    # Ports open last time that this run did not check (for example the last
    # full scan found something outside the common list). Keep showing them.
    for port, item in prev_map.items():
        if port not in scanned_set and port not in current_ports:
            carried = dict(item)
            carried["new"] = False
            carried["stale"] = True
            entry["open"].append(carried)
    entry["open"].sort(key=lambda p: p["port"])

    new_ports = sorted(p for p in current_ports if p not in prev_map and not first_scan)
    gone_ports = sorted(p for p in prev_map if p in scanned_set and p not in current_ports)
    entry["changes"] = {"new": new_ports, "gone": gone_ports, "address_from": None}

    title = entry["label"] + " (" + entry["family"] + ")"
    if first_scan:
        if current_ports:
            messages.append(title + ": first scan, open ports " + port_list_text(sorted(current_ports)))
        else:
            messages.append(title + ": first scan, no open ports found")
    if new_ports:
        messages.append(title + ": NEW open ports " + port_list_text(new_ports))
    if gone_ports:
        messages.append(title + ": ports now closed " + port_list_text(gone_ports))
    unexpected_new = [p for p in new_ports if expected and p not in expected]
    if unexpected_new:
        messages.append(title + ": not in your expected list " + port_list_text(unexpected_new))

    if prev is not None:
        old_address = prev.get("address")
        if old_address and old_address != entry["address"]:
            entry["changes"]["address_from"] = old_address
            messages.append(title + ": address changed " + old_address + " -> " + entry["address"])
        if prev.get("error"):
            messages.append(title + ": scanning works again")
    return messages


def scan_target(label, host, family_name, family, ports, ports_spec, prev, now):
    scanned_set = set(ports)
    try:
        address = scanner.resolve(host, family)
    except OSError as exc:
        return failed_entry(label, host, family_name, prev, now, "cannot resolve " + host + ": " + str(exc))

    set_status(current=label + " (" + family_name + ") " + address, progress=None)
    log("scanning " + label + " " + family_name + " " + host + " -> " + address +
        " ports=" + ports_spec + " (" + str(len(ports)) + " ports, timeout=" +
        str(CONFIG["timeout"]) + "s, workers=" + str(CONFIG["workers"]) +
        ", worst case " + duration_text(worst_case_seconds(len(ports))) + ")")

    def progress(info):
        set_status(progress=info)
        pct = 100.0 * info["done"] / max(info["total"], 1)
        c = info["counts"]
        log("progress " + label + " " + family_name + ": " + str(info["done"]) + "/" +
            str(info["total"]) + " (" + ("%.1f" % pct) + "%) open=" + str(c["open"]) +
            " closed=" + str(c["closed"]) + " filtered=" + str(c["filtered"]) +
            " rate=" + str(info["rate_per_s"]) + "/s elapsed=" + duration_text(info["elapsed_s"]) +
            " eta=" + duration_text(info["eta_s"]) + " reasons=" + json.dumps(info["reasons"]))

    try:
        result = scanner.scan(address, family, ports, CONFIG["timeout"], CONFIG["workers"],
                              CONFIG["banners"], progress=progress,
                              progress_seconds=CONFIG["progress_seconds"], debug=debug)
    except OSError as exc:
        return failed_entry(label, host, family_name, prev, now, "scan failed: " + str(exc))

    entry = {
        "label": label,
        "host": host,
        "family": family_name,
        "scanned_at": now,
        "ports_spec": ports_spec,
        "error": None,
    }
    entry.update(result)
    messages = compare(entry, prev, scanned_set, now)
    counts = result["counts"]
    log("done " + label + " " + family_name + ": open=" + str(counts["open"]) +
        " closed=" + str(counts["closed"]) + " filtered=" + str(counts["filtered"]) +
        " in " + str(result["duration_s"]) + "s reasons=" + json.dumps(result["reasons"]))
    if counts["open"] == 0 and counts["closed"] == 0:
        log("note " + label + " " + family_name + ": every port timed out or errored. Either the " +
            "router drops everything (normal), the scanner's own network blocks outbound, " +
            "or the target banned this scanner's IP.")
    return entry, messages


def failed_entry(label, host, family_name, prev, now, error):
    log(label + " " + family_name + ": " + error)
    if prev is not None:
        entry = dict(prev)
    else:
        entry = {"label": label, "host": host, "family": family_name, "open": []}
    entry["error"] = error
    entry["error_at"] = now
    messages = []
    if prev is None or not prev.get("error"):
        messages.append(label + " (" + family_name + "): " + error)
    return entry, messages


def run_cycle(trigger, force_full=False):
    if not RUN_LOCK.acquire(blocking=False):
        return False
    now = iso_now()
    try:
        set_status(running=True, current="")
        previous = read_json(LATEST_PATH, {})
        prev_targets = previous.get("targets", {})
        last_full = previous.get("last_full_scan")

        full = force_full or full_scan_due(last_full)
        if full:
            ports_spec = "all"
        else:
            ports_spec = CONFIG["ports"]
        ports = scanner.parse_ports(ports_spec)
        log("run start (" + trigger + "), " + ("full scan" if full else "regular scan") +
            ", ports=" + ports_spec)

        targets = {}
        all_messages = []
        for label, host in CONFIG["targets"]:
            for suffix, family_name, family in CONFIG["families"]:
                key = label + "/" + suffix
                entry, messages = scan_target(
                    label, host, family_name, family, ports, ports_spec, prev_targets.get(key), now)
                targets[key] = entry
                all_messages.extend(messages)

        latest = {
            "generated": now,
            "trigger": trigger,
            "ports_spec": ports_spec,
            "last_full_scan": last_full,
            "targets": targets,
        }
        if full:
            latest["last_full_scan"] = now
        write_json(LATEST_PATH, latest)
        write_exports(latest)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        write_json(HISTORY_DIR / ("scan-" + stamp + ".json"), latest)
        prune_history()
        log("run finished, results saved to " + str(CONFIG["data_dir"]) +
            ", " + str(len(all_messages)) + " change message(s)")

        append_events([{"time": now, "text": m} for m in all_messages])
        if all_messages:
            notify("\n".join(all_messages))
        return True
    except Exception as exc:  # keep the scheduler alive whatever happens
        log("run failed: " + repr(exc))
        import traceback
        log(traceback.format_exc().rstrip())
        append_events([{"time": now, "text": "run failed: " + repr(exc)}])
        return False
    finally:
        set_status(running=False, current="", last_run=now, progress=None)
        RUN_LOCK.release()


def scheduler_loop():
    interval = max(CONFIG["interval_minutes"], 1) * 60
    while True:
        run_cycle("scheduled")
        next_at = time.time() + interval
        set_status(next_run=iso_at(next_at))
        log("next scheduled run at " + iso_at(next_at))
        time.sleep(max(next_at - time.time(), 1))


# ------------------------------------------------------------------- web

class Handler(BaseHTTPRequestHandler):
    server_version = "wan-port-scanner"

    def log_message(self, fmt, *args):
        debug("http " + self.address_string() + " " + (fmt % args))

    def send_body(self, code, body, content_type):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, code, data):
        self.send_body(code, json.dumps(data).encode("utf-8"), "application/json")

    def path_and_query(self):
        if "?" in self.path:
            path, query = self.path.split("?", 1)
        else:
            path = self.path
            query = ""
        return path, query

    def do_GET(self):
        path, _query = self.path_and_query()
        if path == "/" or path == "/index.html":
            body = (APP_DIR / "index.html").read_bytes()
            self.send_body(200, body, "text/html; charset=utf-8")
        elif path == "/api/latest":
            self.send_json(200, read_json(LATEST_PATH, {}))
        elif path == "/api/latest.csv":
            self.send_body(200, read_text(LATEST_CSV_PATH).encode("utf-8"), "text/csv; charset=utf-8")
        elif path == "/api/latest.txt":
            self.send_body(200, read_text(LATEST_TXT_PATH).encode("utf-8"), "text/plain; charset=utf-8")
        elif path == "/api/history.csv":
            self.send_body(200, read_text(HISTORY_CSV_PATH).encode("utf-8"), "text/csv; charset=utf-8")
        elif path == "/api/events":
            self.send_json(200, read_events(100))
        elif path == "/api/status":
            status = get_status()
            status["config"] = {
                "targets": [{"label": l, "host": h} for l, h in CONFIG["targets"]],
                "families": [name for _s, name, _f in CONFIG["families"]],
                "ports": CONFIG["ports"],
                "interval_minutes": CONFIG["interval_minutes"],
                "full_scan_hours": CONFIG["full_scan_hours"],
                "expected": sorted(CONFIG["expected"]),
                "notify": bool(CONFIG["notify_url"]),
            }
            self.send_json(200, status)
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(min(length, 4096))
        path, query = self.path_and_query()
        if path != "/api/scan":
            self.send_json(404, {"error": "not found"})
            return
        if get_status()["running"]:
            self.send_json(409, {"error": "a scan is already running"})
            return
        force_full = "full=1" in query
        log("manual scan requested by " + self.address_string() + (" (full)" if force_full else ""))
        worker = threading.Thread(target=run_cycle, args=("manual", force_full), daemon=True)
        worker.start()
        self.send_json(202, {"started": True, "full": force_full})


# ------------------------------------------------------------------ main

def handle_sigterm(_signum, _frame):
    log("stopping")
    sys.exit(0)


def main():
    signal.signal(signal.SIGTERM, handle_sigterm)
    if not CONFIG["targets"]:
        log("TARGETS is empty. Set it to your home DDNS hostname or WAN IP, for example TARGETS=home=myhome.example.net")
        sys.exit(1)
    try:
        scanner.parse_ports(CONFIG["ports"])
    except ValueError as exc:
        log("PORTS is invalid: " + str(exc))
        sys.exit(1)
    check_data_dir()
    try:
        HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        log("ERROR cannot create " + str(HISTORY_DIR) + ": " + str(exc))

    targets_text = ", ".join(l + "=" + h for l, h in CONFIG["targets"])
    log("wan-port-scanner starting, targets: " + targets_text + ", every " +
        str(CONFIG["interval_minutes"]) + " min, web on port " + str(CONFIG["web_port"]))
    regular = len(scanner.parse_ports(CONFIG["ports"]))
    log("config: ports=" + CONFIG["ports"] + " (" + str(regular) + "), timeout=" +
        str(CONFIG["timeout"]) + "s, workers=" + str(CONFIG["workers"]) + ", banners=" +
        str(CONFIG["banners"]) + ", full_scan_hours=" + str(CONFIG["full_scan_hours"]) +
        ", log_level=" + CONFIG["log_level"] + ", progress every " +
        str(CONFIG["progress_seconds"]) + "s")
    log("worst case per target and family: regular scan " +
        duration_text(worst_case_seconds(regular)) + ", full scan " +
        duration_text(worst_case_seconds(65535)))

    threading.Thread(target=scheduler_loop, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", CONFIG["web_port"]), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
