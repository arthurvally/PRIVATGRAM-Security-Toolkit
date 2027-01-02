"""Offline analysis of explicitly supplied, normalized event metadata."""
import ipaddress
import json
import re
import html
from collections import Counter

MAX_BYTES = 2_000_000
MAX_EVENTS = 10000
KINDS = {"dns", "connect", "file_access", "process_start"}
RESOURCES = {"contacts", "location", "camera", "microphone", "documents", "other"}

def analyze(events):
    """Return aggregate observations, never raw paths, domains or payloads."""
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise ValueError("Expected a bounded event list")
    counts = Counter()
    scopes = Counter()
    resources = Counter()
    ports = Counter()
    hints = Counter()
    processes = Counter()
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Invalid event")
        kind = event.get("kind")
        if not isinstance(kind, str) or kind not in KINDS:
            raise ValueError("Unknown event kind")
        counts[kind] += 1
        if kind == "dns":
            domain = event.get("domain")
            if domain is not None:
                if not isinstance(domain, str) or len(domain) > 253 or not re.fullmatch(r"[A-Za-z0-9.-]+", domain):
                    raise ValueError("Invalid DNS name")
                labels = domain.lower().removesuffix(".").split(".")
                if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in labels):
                    raise ValueError("Invalid DNS label")
                if set(labels) & {"telemetry", "analytics", "metrics", "crashlytics"}:
                    hints["dns_label_hint"] += 1
        elif kind == "process_start":
            background = event.get("background")
            if background is not None and type(background) is not bool:
                raise ValueError("Invalid background flag")
            processes["unknown" if background is None else "background" if background else "foreground"] += 1
        elif kind == "connect":
            address = event.get("ip")
            port = event.get("port")
            if not isinstance(address, str) or len(address) > 64:
                raise ValueError("Invalid IP")
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("Invalid port")
            ports[str(port)] += 1
            ip = ipaddress.ip_address(address)
            scopes["global" if ip.is_global else "non_global"] += 1
        elif kind == "file_access":
            resource = event.get("resource")
            if not isinstance(resource, str) or resource not in RESOURCES:
                raise ValueError("Unknown resource category")
            resources[resource] += 1
    return {"schema_version": 2, "event_counts": dict(counts),
            "connection_scope": dict(scopes), "resource_counts": dict(resources),
            "destination_ports": dict(ports), "telemetry_hints": dict(hints),
            "process_activity": dict(processes),
            "limitations": ["Input events are supplied by the caller and are not independently verified.",
                            "Connections do not establish successful transfer or telemetry.",
                            "DNS label hints are lexical indicators, not proof of tracking.",
                            "No events does not establish absence of activity."]}

def load_report(path):
    with open(path, "rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Input exceeds size limit")
    return analyze(json.loads(data))

def render_html(report):
    """Render an escaped, standalone report without external resources."""
    body = html.escape(json.dumps(report, indent=2, sort_keys=True))
    return '<!doctype html><html lang="en"><meta charset="utf-8"><title>Behavioral report</title><h1>Behavioral report</h1><pre>' + body + "</pre></html>"

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events")
    parser.add_argument("--format", choices=["json", "html"], default="json")
    args = parser.parse_args()
    try:
        report = load_report(args.events)
        print(render_html(report) if args.format == "html" else json.dumps(report, indent=2, sort_keys=True))
    except (ValueError, OSError, RecursionError):
        parser.exit(2, "Invalid or unreadable event input\n")
