"""CLI: local APK only; reports never overwrite an existing directory."""
import argparse
import html
import json
from pathlib import Path
import shutil
import sys

from .android import ScanError, inspect


def json_text(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=True, sort_keys=True) + "\n"


def html_text(report: dict) -> str:
    escape = lambda value: html.escape(str(value), quote=True)
    rows = "".join("<tr><td>" + escape(o["rule_id"]) + "</td><td>" + escape(o["evidence_kind"])
                   + "</td><td>" + escape(o["message"]) + "</td><td><code>"
                   + escape(json.dumps(o["evidence"], ensure_ascii=True)) + "</code></td></tr>"
                   for o in report["observations"])
    if not rows:
        rows = '<tr><td colspan="4">No matching review rules; this is not evidence of safety.</td></tr>'
    crypto = report.get("crypto_inventory")
    crypto_section = ""
    if crypto is not None:
        crypto_rows = "".join("<tr><td>" + escape(f["identifier"]) + "</td><td>" + escape(f["kind"])
                              + "</td><td>" + escape(f["entry"]) + "</td><td>" + escape(f["review"]) + "</td></tr>"
                              for f in crypto["findings"])
        if not crypto_rows:
            crypto_rows = '<tr><td colspan="4">No catalog matches. This does not establish absence of cryptography.</td></tr>'
        crypto_section = ('<h2>Cryptographic identifiers</h2><p>Coverage: ' + escape(crypto["coverage"])
                          + '; PQC: ' + escape(crypto["pqc_status"]) + '; runtime use: not assessed.</p>'
                          '<p>Native library name indicators: ' + escape(", ".join(crypto["native_library_name_indicators"]) or "none matched")
                          + '</p><table><thead><tr><th>Identifier</th><th>Evidence type</th><th>DEX entry</th>'
                          '<th>Review</th></tr></thead><tbody>' + crypto_rows + '</tbody></table>')
    return ('<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<meta name="viewport" content="width=device-width, initial-scale=1"><title>PRIVATGRAM Android inspection</title>'
            '<style>body{font:16px system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;color:#172033}'
            'table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccd4df;padding:.6rem;text-align:left;vertical-align:top}'
            'code,pre{overflow-wrap:anywhere;white-space:pre-wrap}aside{background:#fff5d8;padding:1rem}</style>'
            '<h1>PRIVATGRAM Android inspection</h1><p>Package: <strong>' + escape(report["manifest"]["package"])
            + '</strong></p><p>APK SHA-256: <code>' + escape(report["sha256"]) + '</code></p>'
            '<aside>Static observations only. Signature verification is not publisher verification. '
            'Declarations do not establish actual collection or tracking. Crypto identifiers do not establish '
            'algorithm execution, parameter safety or post-quantum protection. No security certification.</aside>'
            '<h2>Review observations</h2><table><thead><tr><th>Rule</th><th>Evidence type</th><th>Interpretation</th><th>Evidence</th></tr></thead><tbody>'
            + rows + '</tbody></table>' + crypto_section + '<h2>Complete report</h2><pre>' + escape(json_text(report)) + '</pre></html>\n')


def write_reports(folder: Path, report: dict, renderer=html_text) -> None:
    # Exclusive directory creation prevents clobbering APKs or existing reports.
    folder.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        for name, content in (("report.json", json_text(report)), ("report.html", renderer(report))):
            with (folder / name).open("x", encoding="utf-8", newline="\n") as out:
                out.write(content)
    except BaseException:
        shutil.rmtree(folder)
        raise


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path, help="locally obtained standalone APK")
    parser.add_argument("--apkanalyzer", type=Path, required=True, help="absolute trusted SDK tool path")
    parser.add_argument("--apksigner", type=Path, required=True, help="absolute trusted SDK tool path")
    parser.add_argument("--output-dir", type=Path, required=True, help="new directory (must not exist)")
    args = parser.parse_args(argv)
    try:
        if args.output_dir.exists() or args.output_dir.is_symlink():
            raise ScanError("output directory must not exist")
        report = inspect(args.apk, args.apkanalyzer, args.apksigner)
        write_reports(args.output_dir, report)
    except (ScanError, OSError) as exc:
        # Do not log untrusted tool text or local paths.
        print("Inspection failed: " + (str(exc) if isinstance(exc, ScanError) else "local file or tool error"), file=sys.stderr)
        return 2
    print("Static inspection completed; review report.json and report.html (not a security verdict).")
    return 0
