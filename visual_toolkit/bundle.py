"""Runtime helpers for source and onedir frozen desktop apps."""
from contextlib import contextmanager
from pathlib import Path
import os
import sys
import time


def root():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])).resolve()
    # macOS onedir uses physical Resources plus Frameworks symlinks. Read
    # trusted packaged data from Resources so the regular-file rule remains
    # strict for external inputs.
    if getattr(sys, "frozen", False) and sys.platform == "darwin":
        resources = Path(sys.executable).resolve().parent.parent / "Resources"
        if (resources / "fixtures").is_dir():
            return resources
    return base


def worker_command(script, *args):
    prefix = [sys.executable, "--worker"] if getattr(sys, "frozen", False) else [sys.executable, "-I", "-B", str(script)]
    return [*prefix, *args]


def await_gate(output):
    """Wait for a private flag created only after process-tree containment.

    A file works in a GUI-subsystem executable even when sys.stdin is None.
    Never run SDK/runtime children if the parent dies before opening the gate.
    """
    gate = output.parent / "start.gate"
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            from .reports import read_regular
            return read_regular(gate, 16) == b"start\n"
        except FileNotFoundError:
            time.sleep(.025)
        except ValueError:
            # The exclusive file may be visible before its tiny write completes.
            time.sleep(.025)
    return False


@contextmanager
def external_runtime():
    """Do not pass frozen-app DLL/library search paths to external JDK/Node.

    Applies inside the isolated worker only, never the UI process.
    """
    if not getattr(sys, "frozen", False):
        yield
        return
    saved = {}
    for key in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH"):
        if key in os.environ:
            saved[key] = os.environ.pop(key)
    setter = None
    try:
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes
            setter = ctypes.WinDLL("kernel32", use_last_error=True).SetDllDirectoryW
            setter.argtypes = (wintypes.LPCWSTR,)
            setter.restype = wintypes.BOOL
            if not setter(None):
                raise OSError(ctypes.get_last_error(), "cannot restore external DLL search")
        yield
    finally:
        if setter is not None:
            setter(str(Path(sys._MEIPASS)))
        os.environ.update(saved)
