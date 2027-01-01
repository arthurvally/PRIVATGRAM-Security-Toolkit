"""Inspect a local desktop executable without executing it (PE/ELF/Mach-O)."""
import argparse
import html
from pathlib import Path
import sys

from .android import ScanError
from .cli import json_text, write_reports
from .desktop import inspect_desktop


def desktop_html(report):
    esc = lambda x: html.escape(str(x), quote=True)
    binary = report["binary"]
    rows = "".join(f'<tr><td>{esc(f["identifier"])}</td><td>{esc(f["kind"])}</td>'
                   f'<td>{esc(f["family"])}</td><td>{esc(f["file_offset"])}</td></tr>' for f in binary["findings"])
    if not rows:
        rows = '<tr><td colspan="4">No allowlist matches; this does not establish safety or absence of tracking.</td></tr>'
    return ('<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<meta name="viewport" content="width=device-width, initial-scale=1"><title>PRIVATGRAM desktop inspection</title>'
            '<style>body{font:16px system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;color:#172033}'
            'table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccd4df;padding:.6rem;text-align:left}'
            'code,pre{overflow-wrap:anywhere;white-space:pre-wrap}aside{background:#fff5d8;padding:1rem}</style>'
            '<h1>PRIVATGRAM desktop inspection</h1><p>Format: <strong>' + esc(binary["format"]) + '</strong></p>'
            '<p>SHA-256: <code>' + esc(report["sha256"]) + '</code></p><p>Coverage: ' + esc(binary["coverage"]) + '</p>'
            '<aside>Static declarations and reference indicators only. No signature or publisher verification, runtime tracking, '
            'data collection, malware or post-quantum security verdict. The file was not executed.</aside>'
            '<h2>Catalog indicators</h2><table><thead><tr><th>Identifier</th><th>Evidence</th><th>Family</th><th>File offset</th>'
            '</tr></thead><tbody>' + rows + '</tbody></table><h2>Complete report</h2><pre>' + esc(json_text(report)) + '</pre></html>\n')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="regular local PE/ELF/Mach-O file")
    parser.add_argument("--output-dir", required=True, type=Path, help="new report directory")
    args = parser.parse_args(argv)
    try:
        if args.output_dir.exists() or args.output_dir.is_symlink():
            raise ScanError("output directory must not exist")
        report = inspect_desktop(args.file)
        write_reports(args.output_dir, report, renderer=desktop_html)
    except (ScanError, OSError) as exc:
        print("Desktop inspection failed: " + (str(exc) if isinstance(exc, ScanError) else "local file or report error"), file=sys.stderr)
        return 2
    print("Desktop static inspection completed; not a security verdict.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
