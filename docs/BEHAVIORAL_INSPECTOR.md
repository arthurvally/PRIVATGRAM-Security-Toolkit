# Behavioral Security Inspector

The offline Python CLI aggregates explicitly supplied, normalized events from a local JSON file. It does not collect events or execute analyzed applications. Use data you are authorized to analyze.

## Usage

From the repository root with Python 3.11 or later:

```sh
python behavioral_inspector.py events.json
python behavioral_inspector.py events.json --format html > behavioral-report.html
python -m unittest -v test_behavioral_inspector
```

The default output is JSON. The HTML report is standalone and escapes the JSON text; it has no external resources. Invalid or unreadable input produces a nonzero exit status (2).

## Input example

```json
[
  {"kind": "dns", "domain": "telemetry.example"},
  {"kind": "connect", "ip": "192.0.2.1", "port": 443},
  {"kind": "file_access", "resource": "contacts"},
  {"kind": "process_start", "background": true}
]
```

The input must be a JSON array of at most 10,000 event objects; the CLI reads at most 2,000,000 bytes of input.

| Event kind | Fields |
| --- | --- |
| `dns` | Optional `domain`: ASCII letters, digits, hyphens and dots; nonempty labels of at most 63 characters, no leading or trailing hyphens, optional single trailing dot, name at most 253 characters. |
| `connect` | Required `ip` (IPv4/IPv6 literal, at most 64 characters) and integer `port` (1–65535). |
| `file_access` | Required `resource`: contacts, location, camera, microphone, documents or other. |
| `process_start` | Optional `background`: true, false or null/omitted (unknown). |

Unknown event kinds and invalid known field values are rejected; unrelated extra fields are not included in reports. A null DNS domain is treated as absent.

## Report schema version 2

- `event_counts`: counts by supported event kind.
- `connection_scope`: global/non-global IP address classification using Python's standard library.
- `resource_counts`: counts by declared resource category.
- `destination_ports`: counts by destination port (string keys).
- `telemetry_hints`: count of DNS names containing at least one exact case-insensitive label from telemetry, analytics, metrics or crashlytics.
- `process_activity`: background, foreground and unknown counts.
- `limitations`: caveats that travel with the report.

Consumers should read `schema_version` and support version 2. No raw domains, IP addresses, file paths or payloads are emitted by the analyzer. Aggregate statistics can still be sensitive; review reports before sharing.

## Limitations

Input events are supplied by the caller and are not independently verified. Network connections are not evidence of successful data transfer; DNS label hints cannot establish tracking. A reported resource category is not proof of actual resource content access, and an empty input does not establish the absence of activity. There is no live monitor, packet capture, app instrumentation, threat verdict or security certification.
