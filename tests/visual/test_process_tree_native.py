"""Actual child cancellation on each host, including Windows Job Objects."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from visual_toolkit.process_tree import ProcessTree


class NativeTreeTest(unittest.TestCase):
    def test_containment_terminates_grandchild(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            gate, ready, survivor = (root / name for name in ("gate", "ready", "survivor"))
            child = f"import time,pathlib; time.sleep(2); pathlib.Path({str(survivor)!r}).touch()"
            parent = f"""import pathlib,subprocess,sys,time
gate=pathlib.Path({str(gate)!r})
deadline=time.monotonic()+10
while not gate.exists() and time.monotonic()<deadline: time.sleep(.01)
if not gate.exists(): sys.exit(2)
subprocess.Popen([sys.executable, '-c', {child!r}])
pathlib.Path({str(ready)!r}).touch()
time.sleep(30)
"""
            proc = subprocess.Popen([sys.executable, "-c", parent],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    **({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {"start_new_session": True}))
            tree = None
            try:
                tree = ProcessTree(proc)
                gate.touch()
                deadline = time.monotonic() + 10
                while not ready.exists() and time.monotonic() < deadline:
                    self.assertIsNone(proc.poll())
                    time.sleep(.02)
                self.assertTrue(ready.exists())
                tree.kill()
                proc.wait(timeout=10)
                time.sleep(2.1)
                self.assertFalse(survivor.exists())
            finally:
                if tree:
                    tree.kill()
                    tree.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
