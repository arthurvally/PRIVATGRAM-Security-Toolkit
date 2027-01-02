"""Opt-in deterministic smoke of the installed GUI and its frozen workers.

No telemetry, credentials, signing material or report content in the receipt.
CI supplies only synthetic APK/desktop files and trusted installed runtimes.
"""
import json
import os
from pathlib import Path
import sys
import tempfile
import time


def main(destination):
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication, QTableWidget
    from .app import MainWindow
    from .jobs import ACTIVE
    from .reports import load_demo
    from .bundle import root

    target = Path(destination).absolute()
    if target.exists():
        return 2
    steps = []
    stage = "init"
    window = None
    try:
        with tempfile.TemporaryDirectory(prefix="pst-self-check-") as directory:
            folder = Path(directory)
            app = QApplication([sys.argv[0]])
            window = MainWindow(QSettings(str(folder / "settings.ini"), QSettings.Format.IniFormat))
            window.show()
            app.processEvents()
            if window.locale != "en" or window.language.count() != 6 or window.windowIcon().isNull():
                raise ValueError("UI identity")
            if not (root() / "package-notices").is_dir() and getattr(sys, "frozen", False):
                raise ValueError("missing package notices")
            for key in ("pe", "elf", "macho", "events"):
                load_demo(key)
            steps.append("brand_and_demos")

            def complete(module):
                nonlocal stage
                stage = module
                window.navigate(module)
                app.processEvents()
                window.start_job(module)
                deadline = time.monotonic() + 180
                while window.job and window.job.status in ACTIVE and time.monotonic() < deadline:
                    app.processEvents()
                    time.sleep(.03)
                app.processEvents()
                if not window.job or window.job.status != "completed" or not window.selected_report:
                    raise ValueError("worker did not complete")
                return window.selected_report.data

            events = folder / "events.json"
            events.write_text('[{"kind":"dns","domain":"analytics.example"}]', encoding="utf-8")
            window.inputs["behavior"] = events
            assert complete("behavior")["event_counts"] == {"dns": 1}
            steps.append("behavior")
            for key, expected in (("PE", "PE"), ("ELF", "ELF"), ("MACHO", "Mach-O")):
                path = os.environ.get("PST_CHECK_" + key)
                if path:
                    window.inputs["desktop"] = Path(path)
                    assert complete("desktop")["binary"]["format"] == expected
                    steps.append("desktop_" + key.lower())
            window.test_suite = "all"
            for key in ("node", "java", "swift"):
                value = os.environ.get("PST_CHECK_" + key.upper())
                if value:
                    window.runtime_paths[key] = Path(value)
                    window.test_backends.add(key)
            classical = complete("crypto")
            assert classical["case_count"] == 292 and classical["passed"] == classical["execution_count"] and classical["failed"] == 0
            assert classical["execution_count"] == 292 * (1 + len(window.test_backends))
            classical_executions = classical["execution_count"]
            steps.append("classical")
            pqc_total = 0
            if "node" in window.runtime_paths:
                pqc = complete("pqc")
                assert pqc["passed"] == pqc["total"] == 22 and pqc["failed"] == 0
                pqc_total = pqc["total"]
                assert window.findChild(QTableWidget, "pqcResults").rowCount() == 22
                steps.append("pqc")
                retained = window.selected_report
                for language in ("ru", "de", "zh-Hans", "uz-Latn", "fr", "en"):
                    window.language.setCurrentIndex(window.language.findData(language))
                    app.processEvents()
                    assert window.selected_report is retained and window.locale == language
                steps.append("languages")
            if os.environ.get("PST_CHECK_APK"):
                window.inputs["android"] = Path(os.environ["PST_CHECK_APK"])
                window.sdk_paths = {name: Path(os.environ["PST_CHECK_" + name.upper()]) for name in ("java", "analyzer", "signer")}
                android = complete("android")
                assert android["signature"]["status"] == "verified"
                assert android["signature"]["publisher_identity"] == "not_verified"
                assert android["manifest"]["package"] == "org.example.visualpreview"
                assert any(x["prefix"] == "com.google.firebase.analytics" for x in android["sdk_indicators"])
                steps.append("android")
            stage = "export"
            window.selected_report.export(folder / "export")
            assert (folder / "export/report.json").is_file() and (folder / "export/report.html").is_file()
            steps.append("export")
            window.close()
            app.processEvents()
        receipt = {"success": True, "checks": steps, "classical_executions": classical_executions,
                   "pqc_checks": pqc_total, "frozen": bool(getattr(sys, "frozen", False))}
        status = 0
    except Exception as exc:
        if window is not None and window.job and window.job.status in ACTIVE:
            window.job.cancel()
            deadline = time.monotonic() + 5
            while window.job.poll() in ACTIVE and time.monotonic() < deadline:
                time.sleep(.02)
        receipt = {"success": False, "checks": steps, "stage": stage, "error_type": type(exc).__name__}
        status = 1
    with target.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
    return status
