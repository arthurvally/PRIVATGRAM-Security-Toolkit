"""Bounded APK inventory using trusted Android SDK tools."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET
import zipfile

MAX_APK = 256 * 1024 * 1024
MAX_EXPANDED = 512 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_OUTPUT = 4 * 1024 * 1024
NS = "{http://schemas.android.com/apk/res/android}"
NAME = re.compile(r"[A-Za-z0-9_.$-]{1,256}\Z")
DIGEST = re.compile(r"Signer #\d+ certificate SHA-256 digest: ([a-fA-F0-9]{64})\s*$")


class ScanError(ValueError):
    """A scan could not produce trustworthy observations."""


def snapshot(source: Path, target: Path) -> tuple[str, int]:
    """Copy once to a private file; hash precisely the bytes inspected."""
    digest = hashlib.sha256()
    count = 0
    # O_NONBLOCK avoids hanging on a FIFO substituted between stat and open.
    if not source.is_file() or source.is_symlink():
        raise ScanError("input must be a regular APK file, not a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(source, flags), "rb") as inp, target.open("xb") as out:
        before = os.fstat(inp.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_APK:
            raise ScanError("input is not a regular APK within the size limit")
        while block := inp.read(1024 * 1024):
            count += len(block)
            if count > MAX_APK:
                raise ScanError("APK exceeds size limit")
            digest.update(block)
            out.write(block)
        after = os.fstat(inp.fileno())
        if count != before.st_size or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ScanError("input changed while reading")
    return digest.hexdigest(), count


def inventory(path: Path) -> dict:
    """Inspect ZIP headers only: never extract entries or execute code."""
    # APKs under our limits need neither ZIP64 nor multi-disk archives. Bound
    # central-directory allocation before Python constructs ZipInfo objects.
    with path.open("rb") as source:
        length = path.stat().st_size
        source.seek(max(0, length - 65557))
        tail = source.read(65557)
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or len(tail) - pos < 22:
        raise ScanError("missing ZIP end record")
    _, disk, cd_disk, disk_entries, total, cd_size, cd_offset, comment = struct.unpack_from("<4s4H2LH", tail, pos)
    if (disk or cd_disk or disk_entries != total or not 0 < total <= MAX_ENTRIES
            or cd_size > 16 * 1024 * 1024 or cd_offset + cd_size != length - len(tail) + pos
            or pos + 22 + comment != len(tail)):
        raise ScanError("unsupported or oversized ZIP central directory")
    try:
        with zipfile.ZipFile(path) as apk:
            entries = apk.infolist()
            if len(entries) != total:
                raise ScanError("APK has an unsupported number of ZIP entries")
            seen: set[str] = set()
            expanded = 0
            dex = 0
            for item in entries:
                name = item.orig_filename
                segments = name.rstrip("/").split("/")
                mode = (item.external_attr >> 16) & 0o170000
                if (not name or len(name) > 1024 or name.startswith("/") or "\\" in name
                    or ":" in name or any(ord(c) < 32 for c in name)
                    or any(x in ("", ".", "..") for x in segments)
                    or name.rstrip("/") in seen or mode not in (0, stat.S_IFREG, stat.S_IFDIR)
                    or item.flag_bits & 1 or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                    raise ScanError("unsafe or unsupported ZIP entry")
                seen.add(name.rstrip("/"))
                expanded += item.file_size
                if expanded > MAX_EXPANDED or item.file_size > MAX_APK:
                    raise ScanError("expanded APK exceeds size limit")
                if item.file_size > 1024 * 1024 and item.file_size > max(1, item.compress_size) * 500:
                    raise ScanError("suspicious ZIP compression ratio")
                dex += bool(re.fullmatch(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex", name))
            if "AndroidManifest.xml" not in apk.namelist():
                raise ScanError("missing APK manifest")
            return {"entries": len(entries), "expanded_bytes": expanded, "dex_files": dex}
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError) as exc:
        raise ScanError("invalid or unsupported APK archive") from exc


def _name(value: str | None) -> str:
    if value is None or not NAME.fullmatch(value):
        raise ScanError("invalid manifest identifier")
    return value


def parse_manifest(text: str) -> dict:
    if len(text) > MAX_OUTPUT or re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.I):
        raise ScanError("unsupported manifest XML")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ScanError("SDK returned malformed manifest") from exc
    if root.tag != "manifest" or root.get("split"):
        raise ScanError("only standalone/base APKs are supported")
    package = _name(root.get("package"))
    app = root.find("application")
    if app is None:
        raise ScanError("manifest lacks application element")
    declarations = []
    for node in root:
        if node.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            cap = node.get(NS + "maxSdkVersion")
            declarations.append({"name": _name(node.get(NS + "name")), "kind": node.tag,
                                 "max_sdk": int(cap) if cap and re.fullmatch(r"[0-9]{1,5}", cap) else cap and "unknown"})
    if len(declarations) > 2048:
        raise ScanError("too many permission declarations")
    sdk = root.find("uses-sdk")
    def number(value):
        return int(value) if value and re.fullmatch(r"[0-9]{1,10}", value) else None
    def flag(key):
        value = app.get(NS + key)
        return {"true": True, "false": False}.get(value)
    version = root.get(NS + "versionName")
    if version is not None and (len(version) > 128 or any(ord(c) < 32 for c in version)):
        raise ScanError("invalid version name")
    return {"package": package, "version_name": version, "version_code": number(root.get(NS + "versionCode")),
            "min_sdk": number(sdk.get(NS + "minSdkVersion")) if sdk is not None else None,
            "target_sdk": number(sdk.get(NS + "targetSdkVersion")) if sdk is not None else None,
            "permissions": sorted(declarations, key=lambda d: (d["name"], d["kind"], str(d["max_sdk"]))),
            "debuggable_explicit": flag("debuggable"), "cleartext_explicit": flag("usesCleartextTraffic"),
            "network_security_config_declared": app.get(NS + "networkSecurityConfig") is not None}


def parse_signers(text: str) -> list[str]:
    hashes = sorted(set(m.group(1).lower() for line in text.splitlines() if (m := DIGEST.fullmatch(line.strip()))))
    if not hashes:
        raise ScanError("signature verifier did not report signer fingerprints")
    return hashes


def windows_command(tool: Path, args: list[str], java_home: str) -> list[str]:
    """Launch SDK Java entry points directly, never through cmd.exe/.bat.

    The user selects the trusted SDK installation via its original launcher.
    Missing or incompatible SDK layouts fail closed.
    """
    java = Path(java_home) / "bin" / "java.exe"
    if not java.is_absolute() or not java.is_file():
        raise ScanError("Windows requires an absolute trusted JAVA_HOME with bin/java.exe")
    if not tool.is_absolute() or not tool.is_file():
        raise ScanError("trusted Windows SDK launcher must be an absolute file path")
    cmd = [str(java), "-Xmx512m", "-Dfile.encoding=UTF-8"]
    if tool.name.lower() == "apksigner.bat":
        jar = tool.parent / "lib" / "apksigner.jar"
        entry = ["-jar", str(jar)]
    elif tool.name.lower() == "apkanalyzer.bat":
        home = tool.parent.parent
        jar = home / "lib" / "apkanalyzer-classpath.jar"
        if ";" in str(jar):
            raise ScanError("unsupported semicolon in SDK classpath")
        entry = [f"-Dcom.android.sdklib.toolsdir={home}", "-cp", str(jar),
                 "com.android.tools.apk.analyzer.ApkAnalyzerCli"]
    else:
        raise ScanError("expected apksigner.bat or apkanalyzer.bat")
    if not jar.is_file():
        raise ScanError("trusted SDK Java archive missing")
    return cmd + entry + args


def bounded_process(command: list[str], work: Path, env: dict, timeout=65) -> tuple[int, str]:
    """Direct trusted Java process; bound both pipes and wall-clock time.

    No batch shell or APK-controlled command line. Not an OS sandbox.
    """
    with subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        exceeded = threading.Event()
        read_failed = threading.Event()
        output = bytearray()

        def stop():
            try:
                proc.kill()
            except ProcessLookupError:
                pass

        def drain(pipe, capture):
            count = 0
            try:
                while block := pipe.read1(65536):
                    count += len(block)
                    if count >= MAX_OUTPUT:
                        exceeded.set()
                        stop()
                        return
                    if capture:
                        output.extend(block)
            except OSError:
                read_failed.set()
                stop()

        threads = [threading.Thread(target=drain, args=(proc.stdout, True)),
                   threading.Thread(target=drain, args=(proc.stderr, False))]
        for thread in threads:
            thread.start()
        timed_out = False
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            stop()
            proc.wait()
        finally:
            for thread in threads:
                thread.join()
        if timed_out:
            raise ScanError("SDK tool exceeded time limit")
        if exceeded.is_set():
            raise ScanError("SDK tool exceeded output limit")
        if read_failed.is_set():
            raise ScanError("SDK tool output could not be read")
        try:
            return code, output.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ScanError("SDK returned invalid text") from exc


def sdk_call(tool: Path, args: list[str], work: Path) -> tuple[int, str]:
    """Execute only an explicitly selected trusted SDK tool on a private snapshot.
    Process/time/output limits are not a hostile-code sandbox.
    """
    if os.name == "nt":
        command = windows_command(tool, args, os.environ.get("JAVA_HOME", ""))
        system_root = os.environ.get("SystemRoot", "")
        if not Path(system_root).is_absolute():
            raise ScanError("Windows SystemRoot is missing")
        env = {"SystemRoot": system_root, "PATH": str(Path(system_root) / "System32"),
               "USERPROFILE": str(work), "HOME": str(work), "TEMP": str(work), "TMP": str(work)}
        return bounded_process(command, work, env)
    if os.name != "posix":
        raise ScanError("unsupported SDK host platform")
    import resource
    if not tool.is_absolute() or not tool.is_file() or not os.access(tool, os.X_OK):
        raise ScanError("trusted SDK executable must be an absolute executable path")
    # Do not forward GitHub tokens, credentials, proxy settings, or JVM flags.
    env = {"PATH": os.pathsep.join(p for p in os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(p)),
           "HOME": str(work), "TMPDIR": str(work), "LC_ALL": "C", "JAVA_TOOL_OPTIONS": "-Xmx512m"}
    if os.environ.get("JAVA_HOME"):
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT, MAX_OUTPUT))
        resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    with tempfile.TemporaryFile(dir=work) as stdout, tempfile.TemporaryFile(dir=work) as stderr:
        proc = subprocess.Popen([str(tool), *args], cwd=work, env=env, stdin=subprocess.DEVNULL,
                                stdout=stdout, stderr=stderr, start_new_session=True, preexec_fn=limits)
        try:
            code = proc.wait(timeout=65)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise ScanError("SDK tool exceeded time limit") from exc
        # Detect output at the limit even if the executable returned zero.
        if stdout.tell() >= MAX_OUTPUT or stderr.tell() >= MAX_OUTPUT:
            raise ScanError("SDK tool exceeded output limit")
        stdout.seek(0)
        try:
            output = stdout.read(MAX_OUTPUT).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ScanError("SDK returned invalid text") from exc
        return code, output


def inspect(source: Path, apkanalyzer: Path, apksigner: Path, runner=sdk_call) -> dict:
    from .rules import evaluate, sdk_indicators, RULESET_VERSION
    from .crypto import inventory_crypto
    with tempfile.TemporaryDirectory(prefix="pst-inspector-") as folder:
        work = Path(folder)
        target = work / "target.apk"
        sha, size = snapshot(source, target)
        archive = inventory(target)
        code, signing = runner(apksigner, ["verify", "--print-certs", "target.apk"], work)
        if code:
            raise ScanError("APK signature verification failed or SDK tool error; no verified report")
        certs = parse_signers(signing)
        code, manifest_xml = runner(apkanalyzer, ["manifest", "print", "target.apk"], work)
        if code:
            raise ScanError("SDK manifest analysis failed")
        manifest = parse_manifest(manifest_xml)
        if archive["dex_files"]:
            code, packages = runner(apkanalyzer, ["dex", "packages", "--defined-only", "target.apk"], work)
            if code:
                raise ScanError("SDK package inventory failed")
            indicators = sdk_indicators(packages)
            coverage = "limited_prefix_inventory"
        else:
            indicators, coverage = [], "no_dex_entries"
        crypto = inventory_crypto(target)
        return {"schema": "pst-android-inspection-v2", "ruleset": RULESET_VERSION,
                "mode": "static_local", "sha256": sha, "size_bytes": size, "archive": archive,
                "signature": {"status": "verified", "signer_sha256": certs, "publisher_identity": "not_verified"},
                "manifest": manifest, "sdk_indicators": indicators, "sdk_coverage": coverage,
                "crypto_inventory": crypto,
                "observations": evaluate(manifest, indicators),
                "not_assessed": ["permission_grants_or_use", "actual_data_collection", "network_behavior",
                                 "server_behavior", "store_declarations", "publisher_identity", "complete_sdk_inventory",
                                 "OWASP_compliance", "malware_detection"]}
