import json
import re
from collections import Counter, defaultdict
from pathlib import Path

SSH_FAIL_RE = re.compile(r"Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)")


def analyze_ssh(path: Path) -> list[dict]:
    counts: Counter[str] = Counter()
    for line in path.read_text(encoding="utf-8").splitlines():
        m = SSH_FAIL_RE.search(line)
        if m:
            counts[m.group("ip")] += 1
    return [
        {"rule": "SSH_BRUTE_FORCE", "severity": "HIGH", "source_ip": ip, "failures": cnt}
        for ip, cnt in counts.items()
        if cnt >= 3
    ]


def analyze_dns(path: Path) -> list[dict]:
    by_domain: dict[str, list[str]] = defaultdict(list)
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            by_domain[parts[1].lower()].append(parts[0])
    alerts = []
    for domain, ips in by_domain.items():
        labels = domain.split(".")
        max_len = max((len(x) for x in labels), default=0)
        if len(ips) >= 4 or max_len >= 25:
            alerts.append({
                "rule": "DNS_BEACON_OR_TUNNEL",
                "severity": "MEDIUM",
                "domain": domain,
                "queries": len(ips),
                "max_label_len": max_len,
            })
    return alerts


def main() -> None:
    base = Path(__file__).resolve().parent.parent
    alerts = analyze_ssh(base / "samples/auth.log") + analyze_dns(base / "samples/dns.log")
    out = base / "output/alerts.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(alerts, indent=2), encoding="utf-8")
    print(f"Alerts generated: {len(alerts)} -> {out}")


if __name__ == "__main__":
    main()
