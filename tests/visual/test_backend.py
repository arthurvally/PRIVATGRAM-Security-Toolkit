import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from inspector.desktop import inspect_desktop
from behavioral_inspector import load_report
from visual_toolkit.i18n import LANGUAGES, normalized_locale, text
from visual_toolkit.jobs import Job, ACTIVE, worker_env
from visual_toolkit.reports import Report, load_demo, read_regular

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_desktop_inspector import pe_fixture, elf_fixture, mach_fixture


def await_job(job, seconds=8):
    deadline = time.monotonic() + seconds
    while job.status in ACTIVE and time.monotonic() < deadline:
        job.poll()
        time.sleep(0.01)
    if job.status in ACTIVE:
        job.cancel()
        raise AssertionError("worker did not finish")
    return job.status


class VisualBackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def file(self, name, data):
        p = self.root / name
        p.write_bytes(data)
        return p

    def test_desktop_worker_parity_three_formats(self):
        for name, fixture in (("Windows ü.exe", pe_fixture()), ("Linux ELF", elf_fixture()), ("macOS Mach-O", mach_fixture())):
            path = self.file(name, fixture)
            job = Job("desktop")
            job.start(path)
            self.assertEqual(await_job(job), "completed")
            self.assertEqual(job.result.data, inspect_desktop(path))
            self.assertEqual(job.result.data["sha256"], hashlib.sha256(fixture).hexdigest())
            self.assertIsNone(job._tmp)

    def test_behavioral_worker_parity_and_privacy(self):
        path = self.file("sample.json", b'[{"kind":"dns","domain":"analytics.example"},{"kind":"connect","ip":"192.0.2.1","port":443}]')
        job = Job("behavior"); job.start(path)
        self.assertEqual(await_job(job), "completed")
        self.assertEqual(job.result.data, load_report(path))
        self.assertNotIn(b"analytics.example", job.result.json_bytes)
        self.assertNotIn(b"192.0.2.1", job.result.html_bytes)

    def test_invalid_input_and_reports(self):
        for module, content in (("desktop", b"not an executable"), ("behavior", b'{"kind":"dns"}')):
            path = self.file(module, content)
            job = Job(module); job.start(path)
            self.assertEqual(await_job(job), "failed")
            self.assertIsNone(job.result)
        for path in (self.root / "missing", self.root, self.file("empty", b""),
                     self.file("large", b"x" * 2_000_001)):
            job = Job("behavior"); job.start(path)
            self.assertEqual(job.status, "invalid_input")
            self.assertIsNone(job.result)
        p = self.file("events", b"[]")
        link = self.root / "link"
        try:
            link.symlink_to(p)
        except OSError:
            return
        job = Job("behavior"); job.start(link)
        self.assertEqual(job.status, "invalid_input")
        with self.assertRaises((ValueError, OSError)):
            read_regular(link, 100)

    def test_cancel_and_timeout(self):
        path = self.file("events.json", b"[]")
        job = Job("behavior")
        job.start(path)
        job.cancel()
        self.assertEqual(await_job(job), "cancelled")
        self.assertIsNone(job.result)
        job = Job("behavior", timeout=0.000001)
        job.start(path)
        # Hold the observed state at running to test deadline deterministically.
        with patch.object(job._process, "poll", return_value=None):
            job.poll()
        self.assertEqual(await_job(job), "timeout")
        self.assertIsNone(job.result)

    def test_no_clobber_and_original_export(self):
        report = load_demo("pe")
        out = self.root / "new report"
        report.export(out)
        self.assertEqual((out / "report.json").read_bytes(), report.json_bytes)
        self.assertEqual((out / "report.html").read_bytes(), report.html_bytes)
        with self.assertRaises(FileExistsError):
            report.export(out)
        self.assertEqual((out / "report.json").read_bytes(), report.json_bytes)

    def test_demo_and_unknown_schema(self):
        for key in ("pe", "elf", "macho", "events"):
            report = load_demo(key)
            self.assertEqual(report.provenance, "demo")
            self.assertIsInstance(report.data, dict)
        with self.assertRaises(ValueError):
            Report("desktop", "demo", b'{"schema":"v999"}', b"example")
        with self.assertRaises(ValueError):
            Report("behavior", "local", b'{"schema_version":2,"schema_version":2}', b"example")
        with self.assertRaises(ValueError):
            Report("behavior", "local", b'{"schema_version":2,"event_counts":{"dns":NaN}}', b"example")

    def test_minimal_env(self):
        with patch.dict(os.environ, {"PRIVATE_TOKEN": "secret", "PYTHONPATH": "somewhere", "HTTP_PROXY": "http://example.invalid"}):
            env = worker_env(self.root)
        for forbidden in ("PRIVATE_TOKEN", "PYTHONPATH", "HTTP_PROXY", "PATH"):
            self.assertNotIn(forbidden, env)

    def test_localization(self):
        self.assertEqual(normalized_locale(None), "en")
        self.assertEqual(normalized_locale("other"), "en")
        self.assertEqual(text("workspace"), "Workspace")
        self.assertEqual(len(set(text("workspace", lang) for lang, _ in LANGUAGES)), 6)


if __name__ == "__main__":
    unittest.main()
