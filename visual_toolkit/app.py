"""Native Qt Widgets preview. Existing analyzers are connected, not rewritten."""
from pathlib import Path
import sys
import uuid

from PySide6.QtCore import Qt, QSettings, QTimer
from PySide6.QtGui import QPixmap, QIcon
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QSizePolicy,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget, QHeaderView,
)

from .i18n import LANGUAGES, normalized_locale, text
from .jobs import ACTIVE, Job
from .android_sdk import SDK
from .crypto_tests import SUITES, checked_options
from .bundle import root
from .reports import load_demo

ROOT = root()
MODULE_TITLES = {"desktop": "Desktop Inspector", "android": "Android Inspector",
                 "crypto": "Classical Crypto Tests", "behavior": "Behavioral Inspector",
                 "pqc": "Post-Quantum Tests"}
PAGES = ("overview", "desktop", "android", "crypto", "behavior", "pqc", "reports", "setup")
DEMO_LABELS = {"pe": "Windows · PE", "elf": "Linux · ELF", "macho": "macOS · Mach-O", "events": "JSON"}
MAX_HISTORY_BYTES = 64 * 1024 * 1024
MAX_HISTORY = 8
MAX_ROWS = 1000
RAW_DISPLAY_LIMIT = 128 * 1024

STYLE = """
QWidget { background:#0b1119; color:#edf4fa; font-size:14px; }
QFrame#sidebar, QFrame#header { background:#0d151f; border:1px solid #27384a; }
QFrame#card { background:#111c29; border:1px solid #27384a; border-radius:12px; }
QFrame#card QLabel, QFrame#card QWidget#cardBody { background:transparent; }
QLabel#heading { font-size:26px; font-weight:700; }
QLabel#subheading { font-size:17px; font-weight:650; }
QLabel#muted { color:#a3b5c7; }
QLabel#brand { font-size:17px; font-weight:750; color:#79dcff; }
QLabel#warning { color:#f6d4a0; background:#30281e; padding:8px; border-radius:6px; }
QPushButton { background:#172435; color:#e9f4fa; border:1px solid #304458; border-radius:8px; padding:10px; }
QPushButton:hover { border-color:#18b5ee; background:#17374c; }
QPushButton:focus, QComboBox:focus, QLineEdit:focus { border:2px solid #18b5ee; }
QPushButton:disabled { color:#8292a3; background:#16212d; border-color:#263749; }
QPushButton#primary { background:#18b5ee;color:#052330;font-weight:700;border:1px solid #18b5ee; }
QPushButton#nav { text-align:left; background:#0d151f;border:1px solid transparent; padding:10px; }
QPushButton#nav:checked { background:#153447;color:#9ee8ff;border:1px solid #28516b; }
QComboBox, QLineEdit, QPlainTextEdit, QTableWidget { background:#0d1926; border:1px solid #304458; padding:6px; }
QComboBox QAbstractItemView { background:#172435; selection-background-color:#23516d; }
QTableWidget { gridline-color:#27384a; selection-background-color:#23516d; }
QHeaderView::section { background:#172435; color:#b6c8d8; border:0; padding:8px; }
QProgressBar {border:1px solid #304458;border-radius:5px;background:#172435;}
QProgressBar::chunk {background:#18b5ee;}
"""


def label(value, style="", wrap=True):
    widget = QLabel()
    widget.setTextFormat(Qt.TextFormat.PlainText)  # never interpret evidence as HTML
    widget.setText(str(value))
    widget.setWordWrap(wrap)
    if style:
        widget.setObjectName(style)
    return widget


def button(value, callback, primary=False):
    widget = QPushButton(value)
    if primary:
        widget.setObjectName("primary")
    widget.clicked.connect(callback)
    return widget


def card():
    widget = QFrame()
    widget.setObjectName("card")
    layout = QVBoxLayout(widget)
    layout.setContentsMargins(16, 16, 16, 16)
    layout.setSpacing(10)
    return widget, layout


class MainWindow(QMainWindow):
    def __init__(self, settings=None):
        super().__init__()
        self.settings = settings if settings is not None else QSettings("PRIVATGRAM", "VisualToolkit")
        self.locale = normalized_locale(self.settings.value("locale", "en"))
        self.page = "overview"
        self.inputs = {}
        self.job = None
        self.status = {"desktop": "idle", "behavior": "idle", "android": "idle"}
        self.sdk_paths = {}
        self.runtime_paths = {}
        self.test_backends = set()
        self.test_suite = "all"
        self.status.update({"crypto": "idle", "pqc": "idle"})
        self.history = []
        self.history_notice = False
        self.selected_report = None
        self.setWindowTitle("PRIVATGRAM · Visual Security Toolkit")
        self.setWindowIcon(QIcon(str(ROOT / "docs" / "assets" / "pst-logo.png")))
        self.resize(1240, 820)
        self.setMinimumSize(850, 590)
        self.setStyleSheet(STYLE)

        shell = QWidget()
        outer = QHBoxLayout(shell)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(246)
        left = QVBoxLayout(sidebar)
        left.setContentsMargins(14, 20, 14, 14)
        left.setSpacing(6)
        logo = QLabel()
        image = QPixmap(str(ROOT / "docs" / "assets" / "pst-logo.png"))
        if not image.isNull():
            logo.setPixmap(image.scaled(66, 66, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        left.addWidget(logo)
        brand = label("PRIVATGRAM", "brand")
        brand.setAlignment(Qt.AlignmentFlag.AlignCenter)
        left.addWidget(brand)
        product = label("Visual Security Toolkit", "muted")
        product.setAlignment(Qt.AlignmentFlag.AlignCenter)
        left.addWidget(product)
        left.addSpacing(18)
        self.nav = {}
        for name in PAGES:
            control = button("", lambda checked=False, target=name: self.navigate(target))
            control.setCheckable(True)
            control.setObjectName("nav")
            self.nav[name] = control
            left.addWidget(control)
        left.addStretch()
        self.sidebar_note = label("", "muted")
        left.addWidget(self.sidebar_note)
        outer.addWidget(sidebar)

        right = QWidget()
        column = QVBoxLayout(right)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(0)
        header = QFrame()
        header.setObjectName("header")
        top = QHBoxLayout(header)
        top.setContentsMargins(18, 12, 18, 12)
        self.breadcrumb = label("", "subheading")
        top.addWidget(self.breadcrumb, 1)
        self.language_label = label("", "muted")
        top.addWidget(self.language_label)
        self.language = QComboBox()
        self.language.setObjectName("languageSwitcher")
        for code, name in LANGUAGES:
            self.language.addItem(name, code)
        self.language.setCurrentIndex(self.language.findData(self.locale))
        self.language.currentIndexChanged.connect(self.change_language)
        top.addWidget(self.language)
        column.addWidget(header)
        self.global_status = label("", "muted")
        self.global_status.setContentsMargins(18, 6, 18, 6)
        column.addWidget(self.global_status)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(6)
        self.progress.hide()
        column.addWidget(self.progress)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        column.addWidget(self.scroll, 1)
        outer.addWidget(right, 1)
        self.setCentralWidget(shell)

        self.timer = QTimer(self)
        self.timer.setInterval(100)
        self.timer.timeout.connect(self.poll_job)
        self.refresh()

    def t(self, key):
        return text(key, self.locale)

    def page_title(self, page):
        return MODULE_TITLES[page] if page in MODULE_TITLES else self.t(page)

    def navigate(self, page):
        if page in PAGES:
            self.page = page
            QTimer.singleShot(0, self.refresh)

    def change_language(self, _index):
        self.locale = normalized_locale(self.language.currentData())
        self.settings.setValue("locale", self.locale)
        self.settings.sync()
        # Refresh display only. Job, selected path, and report objects are retained.
        QTimer.singleShot(0, self.refresh)

    def refresh(self):
        for page, control in self.nav.items():
            control.setText(self.page_title(page))
            control.setChecked(page == self.page)
            control.setAccessibleName(self.page_title(page))
        self.breadcrumb.setText(self.page_title(self.page))
        self.sidebar_note.setText(self.t("dev") + "\n" + self.t("no_network"))
        self.language_label.setText(self.t("language"))
        self.language.setAccessibleName(self.t("language"))
        self.update_global()
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(24, 22, 24, 24)
        layout.setSpacing(14)
        layout.addWidget(label(self.page_title(self.page), "heading"))
        if self.page == "overview":
            self.overview(layout)
        elif self.page in {"desktop", "behavior", "android"}:
            self.analysis_page(layout, self.page)
        elif self.page in {"crypto", "pqc"}:
            self.test_page(layout, self.page)
        elif self.page == "reports":
            self.reports_page(layout)
        else:
            for key in ("choose_locale", "local_only", "no_network", "no_sandbox", "test_limit"):
                layout.addWidget(label(self.t(key), "warning" if key == "no_sandbox" else "muted"))
        layout.addStretch(1)
        self.scroll.setWidget(container)

    def overview(self, layout):
        layout.addWidget(label(self.t("subtitle"), "muted"))
        hero, box = card()
        box.addWidget(label(self.t("evidence"), "subheading"))
        box.addWidget(label(self.t("local_only"), "muted"))
        box.addWidget(button(self.t("open_demo"), lambda: self.open_demo("pe"), True))
        layout.addWidget(hero)
        for page in ("desktop", "behavior", "android", "crypto", "pqc"):
            panel, box = card()
            box.addWidget(label(MODULE_TITLES[page], "subheading"))
            box.addWidget(label(self.t(page + "_desc"), "muted"))
            box.addWidget(button(self.t("connected"),
                                 lambda checked=False, target=page: self.navigate(target)))
            layout.addWidget(panel)

    def analysis_page(self, layout, module):
        layout.addWidget(label(self.t(module + "_desc"), "muted"))
        panel, box = card()
        box.addWidget(label(self.t(module + "_file_limit"), "muted"))
        box.addWidget(label(self.t("local_only"), "warning"))
        row = QHBoxLayout()
        choose = button(self.t("file"), lambda: self.choose_file(module))
        choose.setObjectName("pickFile")
        row.addWidget(choose)
        source_label = label(self.inputs[module].name if module in self.inputs else self.t("not_selected"), "muted")
        row.addWidget(source_label, 1)
        box.addLayout(row)
        busy = self.job is not None and self.job.status in ACTIVE
        choose.setEnabled(not busy)
        if module == "android":
            box.addWidget(label(self.t("sdk_trust"), "warning"))
            for key in ("java", "analyzer", "signer"):
                sdk_row = QHBoxLayout()
                sdk_button = button(self.t("sdk_" + key), lambda checked=False, k=key: self.choose_sdk(k))
                sdk_button.setObjectName("sdk_" + key)
                sdk_button.setEnabled(not busy)
                sdk_row.addWidget(sdk_button)
                sdk_row.addWidget(label(str(self.sdk_paths[key]) if key in self.sdk_paths else self.t("not_selected"), "muted"), 1)
                box.addLayout(sdk_row)
            box.addWidget(label(self.t("sdk_ready" if self.checked_sdk() is not None else "sdk_missing"), "muted"))
        row = QHBoxLayout()
        start = button(self.t("start"), lambda: self.start_job(module), True)
        start.setObjectName("runAnalysis")
        start.setEnabled(module in self.inputs and not busy and (module != "android" or self.checked_sdk() is not None))
        row.addWidget(start)
        stop = button(self.t("cancel"), self.cancel_job)
        stop.setObjectName("cancelAnalysis")
        stop.setEnabled(bool(busy and self.job.module == module and self.job.status == "running"))
        row.addWidget(stop)
        box.addLayout(row)
        box.addWidget(label(self.t(self.status[module]), "muted"))
        layout.addWidget(panel)

        if module != "android":
            self.demo_buttons(layout, module, busy)
        report = self.selected_report
        if report is not None and report.module == module:
            self.report_view(layout, report)
        layout.addWidget(label(self.t(module + "_limit"), "warning"))

    def demo_buttons(self, layout, module, busy):
        demos, demo_box = card()
        demo_box.addWidget(label(self.t("raw_reports"), "subheading"))
        row = QHBoxLayout()
        for key in (("pe", "elf", "macho") if module == "desktop" else ("events",)):
            demo_control = button(DEMO_LABELS[key], lambda checked=False, value=key: self.open_demo(value))
            demo_control.setObjectName("demo_" + key)
            demo_control.setEnabled(not busy)
            row.addWidget(demo_control)
        demo_box.addLayout(row)
        layout.addWidget(demos)

    def test_page(self, layout, module):
        layout.addWidget(label(self.t(module + "_desc"), "muted"))
        panel, box = card()
        busy = bool(self.job and self.job.status in ACTIVE)
        box.addWidget(label(self.t("test_public_only"), "warning"))
        if module == "crypto":
            suites = QComboBox()
            suites.setObjectName("classicalSuite")
            for key in ("all", *SUITES):
                suites.addItem(self.t("suite_" + key), key)
            suites.setCurrentIndex(suites.findData(self.test_suite))
            suites.currentIndexChanged.connect(lambda _i: self.set_test_suite(suites.currentData()))
            suites.setEnabled(not busy)
            box.addWidget(suites)
            box.addWidget(label("Python · " + self.t("test_required"), "muted"))
        else:
            box.addWidget(label(self.t("pqc_coverage")))
            box.addWidget(label(self.t("pqc_node_required"), "warning"))
            box.addWidget(label(self.t("pqc_limit"), "muted"))
        for key in (("node", "java", "swift") if module == "crypto" else ("node",)):
            row = QHBoxLayout()
            available = key != "swift" or sys.platform == "darwin"
            if module == "crypto":
                check = QCheckBox({"node": "Node.js", "java": "Java", "swift": "Swift"}[key])
                check.setObjectName("include_" + key)
                check.setChecked(key in self.test_backends)
                check.setEnabled(not busy and available)
                check.toggled.connect(lambda checked, name=key: self.toggle_backend(name, checked))
                row.addWidget(check)
            pick = button(self.t("runtime_" + key), lambda checked=False, name=key: self.choose_runtime(name))
            pick.setObjectName("runtime_" + key)
            pick.setEnabled(not busy and available)
            row.addWidget(pick)
            row.addWidget(label(str(self.runtime_paths[key]) if key in self.runtime_paths else self.t("not_selected"), "muted"), 1)
            box.addLayout(row)
            if not available:
                box.addWidget(label(self.t("swift_mac_only"), "muted"))
        box.addWidget(label(self.t("runtime_trust"), "warning"))
        row = QHBoxLayout()
        start = button(self.t("start"), lambda: self.start_job(module), True)
        start.setObjectName("runAnalysis")
        start.setEnabled(not busy and self.test_options(module) is not None)
        row.addWidget(start)
        stop = button(self.t("cancel"), self.cancel_job)
        stop.setObjectName("cancelAnalysis")
        stop.setEnabled(bool(busy and self.job.module == module and self.job.status == "running"))
        row.addWidget(stop)
        box.addLayout(row)
        box.addWidget(label(self.t(self.status[module]), "muted"))
        layout.addWidget(panel)
        if self.selected_report and self.selected_report.module == module:
            self.report_view(layout, self.selected_report)
        layout.addWidget(label(self.t("test_limit"), "warning"))

    def set_test_suite(self, key):
        self.test_suite = key

    def toggle_backend(self, key, checked):
        if checked:
            self.test_backends.add(key)
        else:
            self.test_backends.discard(key)
        QTimer.singleShot(0, self.refresh)

    def choose_runtime(self, key):
        if self.job and self.job.status in ACTIVE:
            return
        path, _ = QFileDialog.getOpenFileName(self, self.t("runtime_" + key))
        if path:
            self.runtime_paths[key] = Path(path)
            if self.page == "crypto":
                self.test_backends.add(key)
            QTimer.singleShot(0, self.refresh)

    def test_options(self, module):
        try:
            keys = self.test_backends if module == "crypto" else {"node"}
            return checked_options(module, {"suite": self.test_suite if module == "crypto" else "all",
                                            "runtimes": {k: self.runtime_paths[k] for k in keys}})
        except (ValueError, KeyError, OSError):
            return None

    def checked_sdk(self):
        try:
            return SDK.checked(*(self.sdk_paths[k] for k in ("java", "analyzer", "signer")))
        except (KeyError, ValueError, OSError):
            return None

    def choose_sdk(self, key):
        if self.job and self.job.status in ACTIVE:
            return
        path, _ = QFileDialog.getOpenFileName(self, self.t("sdk_" + key))
        if path:
            self.sdk_paths[key] = Path(path)
            QTimer.singleShot(0, self.refresh)

    def choose_file(self, module):
        if self.job is not None and self.job.status in ACTIVE:
            return
        path, _ = QFileDialog.getOpenFileName(self, self.t("file"), "", "APK (*.apk)" if module == "android" else "")
        if path:
            self.inputs[module] = Path(path)
            self.status[module] = "ready"
            QTimer.singleShot(0, self.refresh)

    def start_job(self, module):
        if self.job and self.job.status in ACTIVE:
            return
        is_test = module in {"crypto", "pqc"}
        if not is_test and module not in self.inputs:
            return
        self.selected_report = None
        self.job = Job(module)
        if is_test:
            self.job.start(crypto=self.test_options(module))
        else:
            self.job.start(self.inputs[module], self.checked_sdk() if module == "android" else None)
        self.status[module] = self.job.status
        if self.job.status == "running":
            self.timer.start()
        QTimer.singleShot(0, self.refresh)

    def cancel_job(self):
        if self.job and self.job.status == "running":
            self.job.cancel()
            self.status[self.job.module] = self.job.status
            QTimer.singleShot(0, self.refresh)

    def poll_job(self):
        if not self.job:
            return
        previous = self.status[self.job.module]
        state = self.job.poll()
        self.status[self.job.module] = state
        if state not in ACTIVE:
            self.timer.stop()
            if self.job.result is not None:
                self.add_report(self.job.result)
            self.refresh()
        elif state != previous:
            self.refresh()

    def update_global(self):
        if self.job:
            message = MODULE_TITLES[self.job.module] + " · " + self.t(self.job.status)
            if self.job.cleanup_warning:
                message += " · " + self.t("cleanup")
        else:
            message = self.t("idle")
        self.global_status.setText(message)
        self.progress.setVisible(bool(self.job and self.job.status in ACTIVE))

    def add_report(self, report):
        self.history.append(report)
        self.selected_report = report
        total = lambda: sum(len(r.json_bytes) + len(r.html_bytes) for r in self.history)
        while len(self.history) > MAX_HISTORY or total() > MAX_HISTORY_BYTES:
            # This only discards the oldest in-memory report, never an exported file.
            self.history.pop(0)
            self.history_notice = True

    def open_demo(self, name):
        if self.job and self.job.status in ACTIVE:
            return
        try:
            report = load_demo(name)
        except (OSError, ValueError, RecursionError, KeyError):
            self.global_status.setText(self.t("demo_error"))
            return
        self.add_report(report)
        self.page = report.module
        QTimer.singleShot(0, self.refresh)

    def reports_page(self, layout):
        panel, box = card()
        box.addWidget(label(self.t("session_reports"), "subheading"))
        if self.history_notice:
            box.addWidget(label(self.t("report_limit"), "warning"))
        if not self.history:
            box.addWidget(label(self.t("report_empty"), "muted"))
        for report in reversed(self.history):
            name = MODULE_TITLES[report.module] + " · " + self.t(report.provenance)
            box.addWidget(button(name, lambda checked=False, value=report: self.show_report(value)))
        layout.addWidget(panel)
        if self.selected_report:
            self.report_view(layout, self.selected_report)

    def show_report(self, report):
        self.selected_report = report
        QTimer.singleShot(0, self.refresh)

    def report_view(self, layout, report):
        data = report.data
        panel, box = card()
        box.addWidget(label(MODULE_TITLES[report.module] + " · " + self.t(report.provenance), "subheading"))
        if report.module == "desktop":
            binary = data["binary"]
            box.addWidget(label(self.t("format") + ": " + binary["format"]))
            box.addWidget(label(self.t("coverage") + " " + binary["coverage"]))
            box.addWidget(label("SHA-256: " + data["sha256"], "muted"))
            findings = binary["findings"]
            box.addWidget(label(self.t("evidence_rows") + ": " + str(len(findings))))
            search = QLineEdit()
            search.setPlaceholderText(self.t("search"))
            search.setAccessibleName(self.t("search"))
            search.setObjectName("indicatorSearch")
            box.addWidget(search)
            category = QComboBox()
            category.setAccessibleName(self.t("category"))
            category.addItem(self.t("all_categories"), "")
            for family in sorted({item["family"] for item in findings}):
                category.addItem(family, family)
            box.addWidget(category)
            table = self.table([self.t(key) for key in ("identifier", "type", "category", "offset")])
            table.setObjectName("evidenceTable")
            def refill():
                query, family = search.text().casefold(), category.currentData()
                matches = [f for f in findings if query in f["identifier"].casefold() and (not family or family == f["family"])]
                self.fill(table, ((f["identifier"], f["kind"], f["family"], f["file_offset"]) for f in matches[:MAX_ROWS]))
                row_count.setText(f"{min(MAX_ROWS, len(matches))} / {len(matches)}")
            row_count = label("", "muted")
            box.addWidget(row_count)
            search.textChanged.connect(lambda _value: refill())
            category.currentIndexChanged.connect(lambda _value: refill())
            refill()
            box.addWidget(table)
            box.addWidget(label(self.t("desktop_limit"), "warning"))
        elif report.module == "android":
            manifest, crypto = data["manifest"], data["crypto_inventory"]
            box.addWidget(label(self.t("apk_package") + ": " + manifest["package"]))
            box.addWidget(label(self.t("apk_sdk") + ": " + str(manifest.get("min_sdk")) + " / " + str(manifest.get("target_sdk"))))
            box.addWidget(label("SHA-256: " + data["sha256"], "muted"))
            box.addWidget(label(self.t("apk_signature"), "warning"))
            groups = [
                ("apk_signers", ("value",), [(x,) for x in data["signature"]["signer_sha256"]], "apkSigners"),
                ("apk_permissions", ("identifier", "type", "apk_max_sdk"), [(p["name"], p["kind"], p.get("max_sdk")) for p in manifest["permissions"]], "apkPermissions"),
                ("apk_indicators", ("identifier", "type"), [(s["label"], s["prefix"]) for s in data["sdk_indicators"]], "apkIndicators"),
                ("apk_observations", ("identifier", "type", "value"), [(o["rule_id"], o["evidence_kind"], o["message"]) for o in data["observations"]], "apkObservations"),
                ("apk_crypto", ("identifier", "type", "category"), [(f["identifier"], f["kind"], f["family"]) for f in crypto["findings"]], "apkCrypto"),
            ]
            box.addWidget(label(self.t("coverage") + " " + data["sdk_coverage"] + " / " + crypto["coverage"], "muted"))
            box.addWidget(label("PQC: " + crypto["pqc_status"], "muted"))
            for title, headers, rows, name in groups:
                box.addWidget(label(self.t(title) + f" · {min(MAX_ROWS, len(rows))} / {len(rows)}", "subheading"))
                table = self.table([self.t(key) for key in headers])
                table.setObjectName(name)
                self.fill(table, rows[:MAX_ROWS])
                box.addWidget(table)
            box.addWidget(label(self.t("android_limit"), "warning"))
        elif report.module in {"crypto", "pqc"}:
            self.test_results(box, report.module, data)
        else:
            box.addWidget(label(self.t("events") + ": " + str(sum(data["event_counts"].values()))))
            box.addWidget(label(self.t("report_hints") + ": " + str(data["telemetry_hints"].get("dns_label_hint", 0))))
            table = self.table([self.t(key) for key in ("group", "value", "count")])
            table.setObjectName("eventTable")
            pairs = [(group, kind, count) for group in ("event_counts", "connection_scope", "resource_counts", "destination_ports", "telemetry_hints", "process_activity")
                     for kind, count in sorted(data[group].items())]
            self.fill(table, pairs[:MAX_ROWS])
            box.addWidget(label(f"{min(MAX_ROWS, len(pairs))} / {len(pairs)}", "muted"))
            box.addWidget(table)
            box.addWidget(label(self.t("behavior_limit"), "warning"))
        raw = QPlainTextEdit()
        raw.setReadOnly(True)
        raw.setMaximumHeight(210)
        raw.setAccessibleName(self.t("original_json"))
        raw.setPlainText(report.json_bytes.decode("utf-8") if len(report.json_bytes) <= RAW_DISPLAY_LIMIT else self.t("raw_limited"))
        box.addWidget(label(self.t("original_json"), "muted"))
        box.addWidget(raw)
        box.addWidget(button(self.t("export"), lambda: self.export(report), True))
        layout.addWidget(panel)

    def test_results(self, box, module, data):
        total = data.get("execution_count", data.get("total"))
        box.addWidget(label(self.t("test_summary") + f" · {data['passed']} / {total}", "subheading"))
        box.addWidget(label(self.t("test_pass") if data["failed"] == 0 else self.t("test_mismatch"),
                            "muted" if data["failed"] == 0 else "warning"))
        progress = QProgressBar()
        progress.setRange(0, total)
        progress.setValue(data["passed"])
        progress.setFormat(f"{data['passed']} / {total}")
        box.addWidget(progress)
        box.addWidget(label(self.t("test_failed") + f": {data['failed']}"))
        for runtime, version in data["versions"].items():
            box.addWidget(label(runtime + " · " + " · ".join(version.values()), "muted"))
        if module == "crypto":
            box.addWidget(label(self.t("test_cases") + f": {data['case_count']} · " +
                                self.t("test_disagreements") + f": {data['disagreements']}"))
            headers = [self.t(k) for k in ("test_suite", "identifier", "test_algorithm", "test_operation")] + data["backends"]
            rows = []
            for suite in data["suites"]:
                for i, case in enumerate(suite["cases"]):
                    outcomes = [suite["reports"][b]["results"][i]["pass"] for b in data["backends"]]
                    rows.append(((self.t("suite_" + suite["id"]), case["id"], case["algorithm"], case["operation"],
                                  *(self.t("test_case_pass" if x else "test_case_fail") for x in outcomes)), not all(outcomes)))
        else:
            box.addWidget(label(self.t("pqc_coverage"), "muted"))
            box.addWidget(label("NIST ACVP · " + data["vectors"]["sourceRevision"], "muted"))
            headers = [self.t(k) for k in ("test_group", "identifier", "test_algorithm", "test_operation", "test_result")]
            rows = []
            for v in data["vectors"]["results"]:
                ok = v["status"] == "pass"
                group = "NIST ACVP" if "tcId" in v else "Node.js"
                identity = f"tg {v['tgId']} / tc {v['tcId']}" if "tcId" in v else "—"
                rows.append(((group, identity, v["parameterSet"], v["operation"], self.t("test_case_pass" if ok else "test_case_fail")), not ok))
            for v in data["interop"]["results"]:
                rows.append((("Python / Node.js", "—", v["algorithm"], v["operation"],
                              self.t("test_case_pass" if v["pass"] else "test_case_fail")), not v["pass"]))
        table = self.table(headers)
        table.setObjectName("classicalResults" if module == "crypto" else "pqcResults")
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        table.resizeColumnsToContents()
        table.setHorizontalScrollMode(QTableWidget.ScrollMode.ScrollPerPixel)
        table.setMinimumHeight(280)
        filter_failed = QCheckBox(self.t("test_only_failed"))
        filter_failed.setObjectName("onlyFailed")
        box.addWidget(filter_failed)
        def refill():
            selected = [row for row, failed in rows if failed or not filter_failed.isChecked()]
            self.fill(table, selected[:MAX_ROWS])
            if table.rowCount():
                table.resizeColumnsToContents()
            count.setText(f"{min(MAX_ROWS, len(selected))} / {len(selected)}")
        count = label("", "muted")
        box.addWidget(count)
        filter_failed.toggled.connect(lambda _checked: refill())
        refill()
        box.addWidget(table)
        box.addWidget(label(self.t("test_limit"), "warning"))

    @staticmethod
    def table(headers):
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.setMinimumHeight(180)
        table.setMaximumHeight(330)
        return table

    @staticmethod
    def fill(table, rows):
        rows = list(rows)
        table.setRowCount(len(rows))
        for i, row in enumerate(rows):
            for j, value in enumerate(row):
                table.setItem(i, j, QTableWidgetItem(str(value)))

    def export(self, report):
        parent = QFileDialog.getExistingDirectory(self, self.t("choose_dir"))
        if not parent:
            return
        try:
            report.export(Path(parent) / ("PST-" + uuid.uuid4().hex[:12]))
            self.global_status.setText(self.t("export_done"))
        except OSError:
            self.global_status.setText(self.t("export_failed"))

    def closeEvent(self, event):
        if self.job and self.job.status in ACTIVE:
            self.job.cancel()
            self.job.poll()
            if self.job.status in ACTIVE:
                event.ignore()
                self.timer.start()
                return
        event.accept()


def main():
    app = QApplication(sys.argv[:1])
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
