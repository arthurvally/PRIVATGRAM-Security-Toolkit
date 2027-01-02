"""Native Qt UI smoke. Requires the separately pinned GUI requirements."""
import os
from pathlib import Path
import tempfile
import time
import unittest
try:
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication, QTableWidget
    from visual_toolkit.app import MainWindow
    from visual_toolkit.jobs import ACTIVE
    QT = True
except ImportError:
    QT = False


@unittest.skipUnless(QT, "optional PySide6 GUI dependency not installed")
class VisualUISmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    @unittest.skipUnless(os.name == "posix", "synthetic POSIX SDK fixture")
    def test_android_page_and_native_worker(self):
        from test_android import make_fixture
        from PySide6.QtWidgets import QPushButton
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            window = MainWindow(QSettings(str(root / "settings.ini"), QSettings.Format.IniFormat))
            window.show()
            window.navigate("android")
            self.app.processEvents()
            self.assertFalse(window.findChild(QPushButton, "runAnalysis").isEnabled())
            apk, sdk = make_fixture(root)
            window.inputs["android"] = apk
            window.sdk_paths = {"java": sdk.java, "analyzer": sdk.analyzer, "signer": sdk.signer}
            window.refresh()
            start = window.findChild(QPushButton, "runAnalysis")
            self.assertTrue(start.isEnabled())
            start.click()
            deadline = time.monotonic() + 8
            while window.job.status in ACTIVE and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(.02)
            if window.job.status in ACTIVE:
                window.cancel_job()
                raise AssertionError("Android worker did not finish")
            self.assertEqual(window.job.status, "completed")
            self.assertEqual(window.findChild(QTableWidget, "apkPermissions").rowCount(), 3)
            self.assertEqual(window.findChild(QTableWidget, "apkIndicators").rowCount(), 2)
            self.assertEqual(window.findChild(QTableWidget, "apkObservations").rowCount(), 6)
            report = window.selected_report
            for lang in ("ru", "de", "zh-Hans", "uz-Latn", "fr", "en"):
                window.language.setCurrentIndex(window.language.findData(lang))
                self.app.processEvents()
                self.assertIs(window.selected_report, report)
                self.assertEqual(window.findChild(QTableWidget, "apkPermissions").rowCount(), 3)
            window.close()
            self.app.processEvents()

    def test_classical_and_pqc_native_pages(self):
        import shutil
        from PySide6.QtWidgets import QPushButton, QCheckBox, QComboBox
        node = shutil.which("node")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            window = MainWindow(QSettings(str(root / "settings.ini"), QSettings.Format.IniFormat))
            window.show()
            window.navigate("crypto")
            self.app.processEvents()
            suite = window.findChild(QComboBox, "classicalSuite")
            suite.setCurrentIndex(suite.findData("baseline"))
            window.findChild(QPushButton, "runAnalysis").click()
            def await_native():
                deadline = time.monotonic() + 60
                while window.job.status in ACTIVE and time.monotonic() < deadline:
                    self.app.processEvents()
                    time.sleep(.02)
                if window.job.status in ACTIVE:
                    window.cancel_job()
                    raise AssertionError("test worker timeout")
                self.assertEqual(window.job.status, "completed")
            await_native()
            self.assertEqual(window.findChild(QTableWidget, "classicalResults").rowCount(), 12)
            window.findChild(QCheckBox, "onlyFailed").setChecked(True)
            self.assertEqual(window.findChild(QTableWidget, "classicalResults").rowCount(), 0)
            window.navigate("pqc")
            self.app.processEvents()
            self.assertFalse(window.findChild(QPushButton, "runAnalysis").isEnabled())
            if node:
                window.runtime_paths["node"] = Path(node)
                window.refresh()
                window.findChild(QPushButton, "runAnalysis").click()
                await_native()
                self.assertEqual(window.findChild(QTableWidget, "pqcResults").rowCount(), 22)
                report = window.selected_report
                for lang in ("ru", "de", "zh-Hans", "uz-Latn", "fr", "en"):
                    window.language.setCurrentIndex(window.language.findData(lang))
                    self.app.processEvents()
                    self.assertIs(window.selected_report, report)
                    self.assertEqual(window.findChild(QTableWidget, "pqcResults").rowCount(), 22)
            window.close()
            self.app.processEvents()

    def test_six_languages_and_report_preservation(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = QSettings(str(Path(directory) / "settings.ini"), QSettings.Format.IniFormat)
            window = MainWindow(settings)
            window.show()
            self.app.processEvents()
            self.assertEqual(window.locale, "en")
            self.assertEqual(window.language.count(), 6)
            window.open_demo("pe")
            self.app.processEvents()
            report = window.selected_report
            self.assertIsNotNone(report)
            self.assertEqual(window.page, "desktop")
            self.assertEqual(window.findChild(QTableWidget, "evidenceTable").rowCount(), 4)
            for lang in ("ru", "de", "zh-Hans", "uz-Latn", "fr", "en"):
                window.language.setCurrentIndex(window.language.findData(lang))
                self.app.processEvents()
                self.assertEqual(window.locale, lang)
                self.assertIs(window.selected_report, report)
                self.assertEqual(window.page, "desktop")
                self.assertEqual(window.findChild(QTableWidget, "evidenceTable").rowCount(), 4)
            window.language.setCurrentIndex(window.language.findData("uz-Latn"))
            self.app.processEvents()
            self.assertEqual(settings.value("locale"), "uz-Latn")
            for page in ("android", "crypto", "pqc", "behavior", "reports", "setup", "overview"):
                window.navigate(page)
                self.app.processEvents()
                self.assertEqual(window.page, page)
            window.open_demo("events")
            self.app.processEvents()
            self.assertIsNotNone(window.findChild(QTableWidget, "eventTable"))
            # Actual explicit file selection model -> native run button -> worker.
            source = Path(directory) / "events.json"
            source.write_text('[{"kind":"dns","domain":"analytics.example"}]', encoding="utf-8")
            window.inputs["behavior"] = source
            window.status["behavior"] = "ready"
            window.refresh()
            from PySide6.QtWidgets import QPushButton
            window.findChild(QPushButton, "runAnalysis").click()
            deadline = time.monotonic() + 8
            while window.job.status in ACTIVE and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.02)
            if window.job.status in ACTIVE:
                window.cancel_job()
                raise AssertionError("worker did not complete")
            self.assertEqual(window.job.status, "completed")
            self.assertEqual(window.selected_report.provenance, "local")
            self.assertEqual(window.selected_report.data["event_counts"], {"dns": 1})
            window.close()
            self.app.processEvents()
            reopened = MainWindow(settings)
            self.assertEqual(reopened.locale, "uz-Latn")
            reopened.close()


if __name__ == "__main__":
    unittest.main()
