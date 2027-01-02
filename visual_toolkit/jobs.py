"""One supervised subprocess per explicit local analysis. No shell or SDK child
processes are used by these two modules. A worker is not an OS sandbox.
"""
from pathlib import Path
import os
import stat
import subprocess
import sys
import tempfile
import time

from .reports import Report

MODULES = {"desktop": 64 * 1024 * 1024, "behavior": 2_000_000}
ACTIVE = {"running", "stopping"}
WORKER = Path(__file__).resolve().with_name("worker.py")


def preflight(module, source):
    if module not in MODULES:
        raise ValueError("unavailable module")
    path = Path(source).absolute()  # deliberately do not resolve a symlink
    info = path.lstat()
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if (not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & reparse
            or not 0 < info.st_size <= MODULES[module]):
        raise ValueError("invalid file type or size")
    return path


def worker_env(folder):
    # No inherited PYTHONPATH, tokens, proxy variables or SDK search paths.
    env = {}
    for key in ("SYSTEMROOT", "WINDIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    env.update({"TMP": str(folder), "TEMP": str(folder), "TMPDIR": str(folder),
                "HOME": str(folder), "USERPROFILE": str(folder)})
    return env


class Job:
    def __init__(self, module, *, timeout=60):
        if module not in MODULES or not 0 < timeout <= 600:
            raise ValueError("unsupported job")
        self.module = module
        self.timeout = timeout
        self.status = "idle"
        self.result = None
        self._process = None
        self._tmp = None
        self._target = None

    def start(self, source):
        if self.status != "idle":
            raise RuntimeError("job already used")
        try:
            path = preflight(self.module, source)
        except (ValueError, OSError):
            self.status = "invalid_input"
            return
        try:
            self._tmp = tempfile.TemporaryDirectory(prefix="pst-visual-")
            work = Path(self._tmp.name).absolute()
            self._output = work / "report"
            self._process = subprocess.Popen(
                [sys.executable, "-I", "-B", str(WORKER), self.module, str(path), str(self._output)],
                shell=False, cwd=str(work), env=worker_env(work),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                **({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {"start_new_session": True}),
            )
            self._deadline = time.monotonic() + self.timeout
            self.status = "running"
        except (OSError, ValueError):
            self.status = "unavailable"
            self._cleanup()

    def _cleanup(self):
        if self._tmp is not None:
            try:
                self._tmp.cleanup()
            except OSError:
                # A leftover private temp folder may need local cleanup.
                self.cleanup_warning = True
            finally:
                self._tmp = None

    cleanup_warning = False

    def _stop(self, target):
        if self.status != "running":
            return
        self._target = target
        self.status = "stopping"
        try:
            self._process.kill()  # only our Python worker; no spawned children
        except ProcessLookupError:
            pass
        except OSError:
            # Keep polling actual process termination; no premature cleanup.
            self._target = "failed"

    def cancel(self):
        self._stop("cancelled")

    def poll(self):
        if self.status not in ACTIVE:
            return self.status
        code = self._process.poll()
        if code is None:
            if self.status == "running" and time.monotonic() >= self._deadline:
                self._stop("timeout")
            return self.status
        if self._target is not None:
            self.status = self._target
        elif code != 0:
            self.status = "failed"
        else:
            try:
                self.result = Report.from_directory(self._output, self.module)
                self.status = "completed"
            except (OSError, ValueError, RecursionError):
                self.status = "invalid_report"
        self._cleanup()
        return self.status
