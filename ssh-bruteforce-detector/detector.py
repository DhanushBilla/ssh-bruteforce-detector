#!/usr/bin/env python3
"""Alert on repeated failed SSH logins from one IP and prepare block rules for review."""
import argparse
import csv
import ipaddress
import re
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

# Anchored at both ends so a crafted username cannot spoof the source IP.
FAILED = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d) \S+ "
    r"sshd(?:-session)?\[\d+\]: Failed (?:password|publickey) for (?:invalid user )?.* "
    r"from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$"
)


def parse(line, year=None):
    match = FAILED.match(line.rstrip())
    if not match:
        return None
    stamp = match["time"]
    try:
        if stamp[0].isdigit():
            when = datetime.fromisoformat(stamp).replace(tzinfo=None)
        else:  # classic syslog has no year
            when = datetime.strptime(f"{year or datetime.now().year} {stamp}", "%Y %b %d %H:%M:%S")
        return when, ipaddress.ip_address(match["ip"])
    except ValueError:
        return None


class Detector:
    def __init__(self, threshold=5, window=300, allow=()):
        self.threshold = threshold
        self.window = timedelta(seconds=window)
        self.allow = [ipaddress.ip_network(a, strict=False) for a in allow]
        self.attempts = defaultdict(deque)
        self.blocked = set()

    def feed(self, line):
        """Return an incident the first time an IP crosses the threshold, else None."""
        event = parse(line)
        if not event:
            return None
        when, ip = event
        if ip in self.blocked or any(ip in net for net in self.allow):
            return None
        times = self.attempts[ip]
        times.append(when)
        while when - times[0] > self.window:
            times.popleft()
        if len(times) < self.threshold:
            return None
        self.blocked.add(ip)
        return {"ip": str(ip), "attempts": len(times),
                "first_seen": times[0].isoformat(), "last_seen": when.isoformat()}


def record(incident, report, rules):
    new = not report.exists()
    with report.open("a", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=incident.keys())
        if new:
            writer.writeheader()
        writer.writerow(incident)
    tool = "ip6tables" if ":" in incident["ip"] else "iptables"
    rule = f"{tool} -I INPUT -s {incident['ip']} -p tcp --dport 22 -j DROP\n"
    if not rules.exists() or rule not in rules.read_text():
        with rules.open("a") as handle:
            handle.write(rule)


def lines(path, follow):
    with open(path, errors="replace") as handle:
        partial = ""
        while True:
            chunk = handle.readline()
            partial += chunk
            if partial.endswith("\n") or (partial and not follow):
                yield partial
                partial = ""
            elif not chunk:
                if not follow:
                    return
                time.sleep(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", help="e.g. /var/log/auth.log")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=300, help="seconds")
    parser.add_argument("--allow", action="append", default=[], help="IP or CIDR never to block")
    parser.add_argument("--follow", action="store_true", help="keep watching for new lines")
    parser.add_argument("--report", type=Path, default=Path("incidents.csv"))
    parser.add_argument("--rules", type=Path, default=Path("block_rules.sh"))
    args = parser.parse_args()
    detector = Detector(args.threshold, args.window, args.allow)
    try:
        for line in lines(args.log, args.follow):
            incident = detector.feed(line)
            if incident:
                print(f"ALERT {incident['ip']}: {incident['attempts']} failed logins", flush=True)
                record(incident, args.report, args.rules)
    except KeyboardInterrupt:
        pass
    except OSError as error:
        sys.exit(f"error: {error}")
    print(f"{len(detector.blocked)} incident(s). Review {args.rules} before running it.")


if __name__ == "__main__":
    main()
