"""Private subprocess entry point for connected local modules."""
from pathlib import Path
import json
import sys

# The supervisor runs this exact script using -I; only the checkout itself is
# supplied as a module path. The user-selected input directory is not imported.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main(argv):
    if not argv or argv[0] not in {"desktop", "behavior", "android"} or len(argv) != (6 if argv[0] == "android" else 3):
        return 2
    module, source, output = argv[:3]
    source, output = Path(source), Path(output)
    try:
        from inspector.android import ScanError
        from inspector.cli import write_reports
        from visual_toolkit.reports import read_regular
        if not source.is_absolute() or not output.is_absolute():
            return 2
        if module == "desktop":
            from inspector.desktop import inspect_desktop
            from inspector.desktop_cli import desktop_html
            report = inspect_desktop(source)
            renderer = desktop_html
        elif module == "android":
            if sys.stdin.buffer.readline(16) != b"start\n":
                return 2
            from inspector.android import inspect
            from inspector.cli import html_text
            from visual_toolkit.android_sdk import SDK
            sdk = SDK.checked(*argv[3:])
            report = inspect(source, sdk.analyzer, sdk.signer, runner=sdk.run)
            renderer = html_text
        else:
            from behavioral_inspector import MAX_BYTES, analyze, render_html
            report = analyze(json.loads(read_regular(source, MAX_BYTES)))
            renderer = render_html
        write_reports(output, report, renderer=renderer)
        return 0
    except (OSError, ValueError, RecursionError, ScanError):
        return 2  # no input paths, raw event data or exception text in logs


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
