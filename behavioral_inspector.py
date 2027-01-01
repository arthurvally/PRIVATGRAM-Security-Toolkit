"""Offline analysis of explicitly supplied, normalized event metadata."""
import ipaddress
import json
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
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Invalid event")
        kind = event.get("kind")
        if not isinstance(kind, str) or kind not in KINDS:
            raise ValueError("Unknown event kind")
        counts[kind] += 1
        if kind == "connect":
            address = event.get("ip")
            port = event.get("port")
            if not isinstance(address, str) or len(address) > 64:
                raise ValueError("Invalid IP")
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("Invalid port")
            ip = ipaddress.ip_address(address)
            scopes["global" if ip.is_global else "non_global"] += 1
        elif kind == "file_access":
            resource = event.get("resource")
            if not isinstance(resource, str) or resource not in RESOURCES:
                raise ValueError("Unknown resource category")
            resources[resource] += 1
    return {"schema_version": 1, "event_counts": dict(counts),
            "connection_scope": dict(scopes), "resource_counts": dict(resources),
            "limitations": ["Input events are supplied by the caller and are not independently verified.",
                            "Connections do not establish successful transfer or telemetry.",
                            "No events does not establish absence of activity."]}

def load_report(path):
    with open(path, "rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Input exceeds size limit")
    return analyze(json.loads(data))

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events")
    args = parser.parse_args()
    try:
        print(json.dumps(load_report(args.events), indent=2, sort_keys=True))
    except (ValueError, OSError, RecursionError):
        parser.exit(2, "Invalid or unreadable event input\n")
