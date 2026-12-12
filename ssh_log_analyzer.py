#!/usr/bin/env python3
"""
ssh-log-analyzer - Detect SSH attacks in Linux authentication logs.

Parses /var/log/auth.log (Debian/Ubuntu/Kali) or /var/log/secure (RHEL)
and reports:
  - Brute force: many failed logins from one IP in a short time window
  - Password spraying: one IP trying many different usernames
  - Possible compromise: a successful login from an IP that was attacking
  - Top attacking IPs and most targeted usernames

Usage:
    python3 ssh_log_analyzer.py samples/auth.log
    python3 ssh_log_analyzer.py /var/log/auth.log --threshold 5 --window 2
    sudo journalctl -u ssh --no-pager -o short-iso | python3 ssh_log_analyzer.py -
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

# ---------------------------------------------------------------------------
# Log line formats
# ---------------------------------------------------------------------------
# Classic syslog:  "Dec 12 10:15:01 kali sshd[1234]: ..."
SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$")
# ISO / journald:  "2026-12-12T10:15:01.123456+01:00 kali sshd[1234]: ..."
ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\S*\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$")

FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)")
INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.a-fA-F:]+)")
ACCEPTED = re.compile(r"Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)")


@dataclass
class Event:
    time: datetime
    kind: str  # "failed" or "accepted"
    user: str
    ip: str
    method: str = ""


@dataclass
class Alert:
    severity: str
    type: str
    ip: str
    detail: str
    first_seen: str
    last_seen: str


@dataclass
class Summary:
    lines_parsed: int = 0
    failed_logins: int = 0
    successful_logins: int = 0
    unique_attacker_ips: int = 0
    top_ips: list[tuple[str, int]] = field(default_factory=list)
    top_users: list[tuple[str, int]] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)


def parse_line(line: str, year: int) -> Event | None:
    match = ISO_TS.match(line)
    if match:
        ts = datetime.strptime(match["ts"], "%Y-%m-%dT%H:%M:%S")
    else:
        match = SYSLOG_TS.match(line)
        if not match:
            return None
        # syslog lines have no year, so we supply it
        ts = datetime.strptime(f"{year} {' '.join(match['ts'].split())}", "%Y %b %d %H:%M:%S")
    msg = match["msg"]

    if m := ACCEPTED.search(msg):
        return Event(ts, "accepted", m["user"], m["ip"], m["method"])
    if m := FAILED.search(msg):
        return Event(ts, "failed", m["user"], m["ip"])
    if m := INVALID.search(msg):
        # "Invalid user" is usually followed by a "Failed password" line for
        # the same attempt, so we do not count it twice.
        return None
    return None


def analyze(lines, year: int, threshold: int, window_min: int, spray_users: int) -> Summary:
    events = [e for line in lines if (e := parse_line(line.rstrip("\n"), year))]
    events.sort(key=lambda e: e.time)

    summary = Summary(lines_parsed=len(events))
    failed = [e for e in events if e.kind == "failed"]
    accepted = [e for e in events if e.kind == "accepted"]
    summary.failed_logins = len(failed)
    summary.successful_logins = len(accepted)

    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in failed:
        by_ip[e.ip].append(e)
    summary.unique_attacker_ips = len(by_ip)
    summary.top_ips = Counter({ip: len(ev) for ip, ev in by_ip.items()}).most_common(10)
    summary.top_users = Counter(e.user for e in failed).most_common(10)

    window = timedelta(minutes=window_min)
    brute_ips = set()

    for ip, ip_events in by_ip.items():
        # 1. Brute force: sliding time window over the failures of this IP
        recent: deque[Event] = deque()
        peak = 0
        for e in ip_events:
            recent.append(e)
            while recent[0].time < e.time - window:
                recent.popleft()
            peak = max(peak, len(recent))
        if peak >= threshold:
            brute_ips.add(ip)
            summary.alerts.append(Alert(
                "high", "brute_force", ip,
                f"{peak} failed logins within {window_min} min ({len(ip_events)} in total)",
                ip_events[0].time.isoformat(), ip_events[-1].time.isoformat(),
            ))

        # 2. Password spraying: many different usernames from the same IP
        users = {e.user for e in ip_events}
        if len(users) >= spray_users:
            summary.alerts.append(Alert(
                "medium", "password_spraying", ip,
                f"{len(users)} different usernames tried: {', '.join(sorted(users)[:8])}"
                + ("..." if len(users) > 8 else ""),
                ip_events[0].time.isoformat(), ip_events[-1].time.isoformat(),
            ))

    # 3. Success after failures from the same IP = possible compromise
    for e in accepted:
        previous = [f for f in by_ip.get(e.ip, []) if f.time <= e.time]
        if previous:
            severity = "critical" if e.ip in brute_ips else "high"
            summary.alerts.append(Alert(
                severity, "success_after_failures", e.ip,
                f"Login ACCEPTED for '{e.user}' ({e.method}) after {len(previous)} failures from this IP",
                previous[0].time.isoformat(), e.time.isoformat(),
            ))

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    summary.alerts.sort(key=lambda a: (order[a.severity], a.first_seen))
    return summary


def to_text(s: Summary) -> str:
    out = [
        "SSH log analysis",
        "=" * 50,
        f"SSH events parsed:   {s.lines_parsed}",
        f"Failed logins:       {s.failed_logins}",
        f"Successful logins:   {s.successful_logins}",
        f"IPs with failures:   {s.unique_attacker_ips}",
        "",
        "Top source IPs (failed logins):",
        *[f"  {ip:<18} {n}" for ip, n in s.top_ips],
        "",
        "Most targeted usernames:",
        *[f"  {user:<18} {n}" for user, n in s.top_users],
        "",
        f"Alerts ({len(s.alerts)}):",
    ]
    if not s.alerts:
        out.append("  none")
    for a in s.alerts:
        out.append(f"  [{a.severity.upper():8}] {a.type:<24} {a.ip}")
        out.append(f"             {a.detail}")
        out.append(f"             {a.first_seen} -> {a.last_seen}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect SSH attacks in auth logs.")
    parser.add_argument("logfile", help="auth.log / secure file, or '-' for stdin")
    parser.add_argument("-f", "--format", choices=["text", "json"], default="text")
    parser.add_argument("-t", "--threshold", type=int, default=5,
                        help="failed logins in the window to flag brute force (default 5)")
    parser.add_argument("-w", "--window", type=int, default=5,
                        help="time window in minutes (default 5)")
    parser.add_argument("--spray-users", type=int, default=5,
                        help="distinct usernames from one IP to flag spraying (default 5)")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                        help="year for syslog lines, which do not include it")
    args = parser.parse_args(argv)

    if args.logfile == "-":
        lines = sys.stdin.readlines()
    else:
        try:
            lines = Path(args.logfile).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as error:
            print(f"Error reading {args.logfile}: {error}", file=sys.stderr)
            return 1

    summary = analyze(lines, args.year, args.threshold, args.window, args.spray_users)
    if args.format == "json":
        print(json.dumps(asdict(summary), indent=2))
    else:
        print(to_text(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
