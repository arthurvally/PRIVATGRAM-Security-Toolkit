"""One supervised private worker per explicit local analysis; not an OS sandbox."""
from pathlib import Path
import os
import json
import stat
import subprocess
import sys
import tempfile
import time

from .reports import Report
from .android_sdk import SDK
from .process_tree import ProcessTree
from .crypto_tests import checked_options

MODULES = {"desktop": 64 * 1024 * 1024, "behavior": 2_000_000, "android": 256 * 1024 * 1024}
TEST_MODULES = {"crypto", "pqc"}
TREE_MODULES = TEST_MODULES | {"android"}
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
    def __init__(self, module, *, timeout=None):
        timeout = (480 if module in TEST_MODULES else 240 if module == "android" else 60) if timeout is None else timeout
        if module not in (MODULES.keys() | TEST_MODULES) or not 0 < timeout <= 600:
            raise ValueError("unsupported job")
        self.module = module
        self.timeout = timeout
        self.status = "idle"
        self.result = None
        self._process = None
        self._tmp = None
        self._target = None
        self._tree = None

    def start(self, source=None, sdk=None, crypto=None):
        if self.status != "idle":
            raise RuntimeError("job already used")
        args = []
        if self.module in TEST_MODULES:
            try:
                args = [json.dumps(checked_options(self.module, crypto))]
                path = "bundled"
            except (ValueError, TypeError, OSError):
                self.status = "runtime_missing"
                return
        else:
            try:
                path = preflight(self.module, source)
            except (ValueError, TypeError, OSError):
                self.status = "invalid_input"
                return
        if self.module == "android":
            try:
                if sdk is None:
                    raise ValueError("SDK not selected")
                sdk = SDK.checked(sdk.java, sdk.analyzer, sdk.signer)
                args = [str(sdk.java), str(sdk.analyzer), str(sdk.signer)]
            except (OSError, ValueError, AttributeError):
                self.status = "sdk_missing"
                return
        try:
            self._tmp = tempfile.TemporaryDirectory(prefix="pst-visual-")
            work = Path(self._tmp.name).absolute()
            self._output = work / "report"
            self._process = subprocess.Popen(
                [sys.executable, "-I", "-B", str(WORKER), self.module, str(path), str(self._output), *args],
                shell=False, cwd=str(work), env=worker_env(work),
                stdin=subprocess.PIPE if self.module in TREE_MODULES else subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                **({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {"start_new_session": True}),
            )
            if self.module in TREE_MODULES:
                self._tree = ProcessTree(self._process)
                # The worker waits at the gate until the tree is contained.
                self._process.stdin.write(b"start\n")
                self._process.stdin.close()
            self._deadline = time.monotonic() + self.timeout
            self.status = "running"
        except (OSError, ValueError):
            self.status = "unavailable"
            if self._process is not None:
                if self._tree:
                    self._tree.kill()
                else:
                    self._process.kill()
                self._process.wait()
                if self._process.stdin:
                    self._process.stdin.close()
            self._cleanup()

    def _cleanup(self):
        if self._tree is not None:
            self._tree.close()
            self._tree = None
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
            if self._tree:
                self._tree.kill()
            else:
                self._process.kill()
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
