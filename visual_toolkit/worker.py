"""Private subprocess entry point for connected local modules."""
from pathlib import Path
import json
import sys

# The supervisor runs this exact script using -I; only the checkout itself is
# supplied as a module path. The user-selected input directory is not imported.
if not getattr(sys, "frozen", False):
    ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(ROOT))


def main(argv):
    lengths = {"desktop": 3, "behavior": 3, "android": 6, "crypto": 4, "pqc": 4}
    if not argv or lengths.get(argv[0]) != len(argv):
        return 2
    module, source, output = argv[:3]
    output = Path(output)
    test_module = module in {"crypto", "pqc"}
    source = source if test_module else Path(source)
    try:
        from inspector.android import ScanError
        from inspector.cli import write_reports
        from visual_toolkit.reports import read_regular
        from visual_toolkit.bundle import await_gate
        if not output.is_absolute() or (not test_module and not source.is_absolute()):
            return 2
        if test_module:
            if source != "bundled" or not await_gate(output):
                return 2
            from visual_toolkit.crypto_tests import checked_options, classical, pqc, html_report
            options = checked_options(module, json.loads(argv[3]))
            # Trusted compiler/launcher internal tools on macOS; never inherit
            # user PATH, NODE_OPTIONS or JAVA_TOOL_OPTIONS.
            if sys.platform == "darwin":
                import os
                os.environ["PATH"] = "/usr/bin:/bin"
            report = classical(options, output.parent) if module == "crypto" else pqc(options)
            renderer = html_report
        elif module == "desktop":
            from inspector.desktop import inspect_desktop
            from inspector.desktop_cli import desktop_html
            report = inspect_desktop(source)
            renderer = desktop_html
        elif module == "android":
            if not await_gate(output):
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
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, ImportError, RecursionError, ScanError):
        return 2  # no input paths, raw event data or exception text in logs


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
