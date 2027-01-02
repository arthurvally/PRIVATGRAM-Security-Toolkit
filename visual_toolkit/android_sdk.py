"""Explicitly selected trusted SDK/JDK layout; no discovery or shell execution."""
from dataclasses import dataclass
from pathlib import Path
import os
from inspector.android import ScanError, bounded_process
from .bundle import external_runtime


def _file(value, name, executable=False):
    path = Path(value)
    if not path.is_absolute() or path.name.lower() != name or not path.is_file():
        raise ScanError("missing trusted SDK/JDK file")
    if executable and not os.access(path, os.X_OK):
        raise ScanError("trusted Java executable is not executable")
    return path


@dataclass(frozen=True)
class SDK:
    java: Path
    analyzer: Path
    signer: Path

    @classmethod
    def checked(cls, java, analyzer, signer):
        windows = os.name == "nt"
        java = _file(java, "java.exe" if windows else "java", True)
        analyzer = _file(analyzer, "apkanalyzer.bat" if windows else "apkanalyzer")
        signer = _file(signer, "apksigner.bat" if windows else "apksigner")
        sdk = cls(java, analyzer, signer)
        for tool in (analyzer, signer):
            sdk.command(tool, [])
        return sdk

    def command(self, tool, args):
        command = [str(self.java), "-Xmx512m", "-Dfile.encoding=UTF-8"]
        if tool == self.analyzer:
            home = tool.parent.parent
            jar = home / "lib" / "apkanalyzer-classpath.jar"
            if os.pathsep in str(jar):
                raise ScanError("unsupported SDK classpath separator")
            entry = [f"-Dcom.android.sdklib.toolsdir={home}", "-cp", str(jar),
                     "com.android.tools.apk.analyzer.ApkAnalyzerCli"]
        elif tool == self.signer:
            jar = tool.parent / "lib" / "apksigner.jar"
            entry = ["-jar", str(jar)]
        else:
            raise ScanError("unknown SDK tool")
        if not jar.is_file():
            raise ScanError("trusted SDK Java archive missing")
        return command + entry + list(args)

    def run(self, tool, args, work):
        # Direct JDK command (never launch vendor batch/shell scripts), retaining
        # the worker's process group or Windows Job Object for cancellation.
        # The existing bounded tool-output implementation is reused.
        env = {"HOME": str(work), "USERPROFILE": str(work), "TMPDIR": str(work),
               "TMP": str(work), "TEMP": str(work), "LC_ALL": "C"}
        if os.name == "nt":
            root = os.environ.get("SystemRoot", "")
            if not Path(root).is_absolute():
                raise ScanError("Windows SystemRoot unavailable")
            env["SystemRoot"] = root
            env["PATH"] = str(Path(root) / "System32")
        command = self.command(tool, args)
        command[1:1] = [f"-Duser.home={work}", f"-Djava.io.tmpdir={work}"]
        with external_runtime():
            return bounded_process(command, work, env)
