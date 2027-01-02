"""Bounded, local evidence reports. Never execute or render imported HTML."""
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
import json
import os
import re
import shutil
import stat

MAX_JSON = 16 * 1024 * 1024
MAX_HTML = 32 * 1024 * 1024
MAX_FINDINGS = 100_000
DEMO_FILES = {
    "pe": ("desktop", "windows-pe-report.html"),
    "elf": ("desktop", "linux-elf-report.html"),
    "macho": ("desktop", "macos-mach-o-report.html"),
    "events": ("behavior", "behavioral-report.html"),
}


def read_regular(path: Path, limit: int) -> bytes:
    """Read a bounded regular-file snapshot, declining links and changes."""
    initial = path.lstat()
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if (not stat.S_ISREG(initial.st_mode)
            or getattr(initial, "st_file_attributes", 0) & reparse
            or not 0 < initial.st_size <= limit):
        raise ValueError("invalid file type or size")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode)
                or not 0 < before.st_size <= limit
                or (before.st_dev, before.st_ino) != (initial.st_dev, initial.st_ino)):
            raise ValueError("input changed before reading")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    marker = lambda s: (s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if len(data) != before.st_size or len(data) > limit or marker(before) != marker(after):
        raise ValueError("input changed while reading")
    return data


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate report key")
        result[key] = value
    return result


def _count(value):
    return type(value) is int and 0 <= value <= 100_000_000


def validate(data, module):
    """Check fields that the GUI interprets; retain all original fields."""
    if not isinstance(data, dict):
        raise ValueError("report object required")
    if module == "desktop":
        if (data.get("schema") != "pst-desktop-inspection-v1"
                or data.get("mode") != "static_local"
                or not isinstance(data.get("sha256"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", data["sha256"])
                or not _count(data.get("size_bytes")) or not data["size_bytes"]
                or not isinstance(data.get("binary"), dict)):
            raise ValueError("unsupported desktop report")
        binary = data["binary"]
        findings = binary.get("findings")
        if (binary.get("format") not in {"PE", "ELF", "Mach-O", "Mach-O universal"}
                or not isinstance(binary.get("coverage"), str)
                or not isinstance(findings, list) or len(findings) > MAX_FINDINGS):
            raise ValueError("invalid desktop fields")
        for item in findings:
            if (not isinstance(item, dict) or not all(isinstance(item.get(k), str)
                    and len(item[k]) <= 1024 for k in ("identifier", "kind", "family"))
                    or not _count(item.get("file_offset"))):
                raise ValueError("invalid finding")
    elif module == "android":
        def text_field(value, limit=1024):
            return isinstance(value, str) and len(value) <= limit
        def rows(items, fields, limit):
            return (isinstance(items, list) and len(items) <= limit and
                    all(isinstance(item, dict) and all(text_field(item.get(k)) for k in fields) for item in items))
        manifest, archive, signature, crypto = (data.get(k) for k in ("manifest", "archive", "signature", "crypto_inventory"))
        if (data.get("schema") != "pst-android-inspection-v2" or data.get("mode") != "static_local"
                or not isinstance(data.get("sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", data["sha256"])
                or type(data.get("size_bytes")) is not int or not 0 < data["size_bytes"] <= 256 * 1024 * 1024
                or not all(isinstance(x, dict) for x in (manifest, archive, signature, crypto))):
            raise ValueError("unsupported Android report")
        if (not text_field(manifest.get("package"), 256)
                or signature.get("status") != "verified" or signature.get("publisher_identity") != "not_verified"
                or not isinstance(signature.get("signer_sha256"), list) or not 0 < len(signature["signer_sha256"]) <= 2048
                or not all(isinstance(x, str) and re.fullmatch(r"[a-f0-9]{64}", x) for x in signature["signer_sha256"])
                or not rows(manifest.get("permissions"), ("name", "kind"), 2048)
                or not rows(data.get("sdk_indicators"), ("prefix", "label", "basis"), 2048)
                or not rows(data.get("observations"), ("rule_id", "evidence_kind", "message"), 4096)
                or not rows(crypto.get("findings"), ("identifier", "kind", "entry", "family", "review"), MAX_FINDINGS)
                or not text_field(crypto.get("coverage")) or not text_field(crypto.get("pqc_status"))
                or not text_field(data.get("sdk_coverage"))
                or not all(type(archive.get(k)) is int and archive[k] >= 0 for k in ("entries", "dex_files", "expanded_bytes"))):
            raise ValueError("invalid Android fields")
        for key in ("min_sdk", "target_sdk", "version_code"):
            if manifest.get(key) is not None and (type(manifest[key]) is not int or not 0 <= manifest[key] <= 9999999999):
                raise ValueError("invalid Android version field")
        if manifest.get("version_name") is not None and not text_field(manifest["version_name"], 128):
            raise ValueError("invalid version name")
        if any(p.get("max_sdk") is not None and p["max_sdk"] != "unknown" and
               (type(p["max_sdk"]) is not int or not 0 <= p["max_sdk"] <= 99999) for p in manifest["permissions"]):
            raise ValueError("invalid permission SDK cap")
    elif module == "behavior":
        if type(data.get("schema_version")) is not int or data["schema_version"] != 2:
            raise ValueError("unsupported behavioral report")
        allowed = {
            "event_counts": {"dns", "connect", "file_access", "process_start"},
            "connection_scope": {"global", "non_global"},
            "resource_counts": {"contacts", "location", "camera", "microphone", "documents", "other"},
            "telemetry_hints": {"dns_label_hint"},
            "process_activity": {"foreground", "background", "unknown"},
        }
        for key, keys in allowed.items():
            mapping = data.get(key)
            if not isinstance(mapping, dict) or not set(mapping) <= keys or not all(_count(v) for v in mapping.values()):
                raise ValueError("invalid aggregate")
        ports = data.get("destination_ports")
        if (not isinstance(ports, dict) or not all(re.fullmatch(r"[1-9][0-9]{0,4}", k)
                and 1 <= int(k) <= 65535 and _count(v) for k, v in ports.items())):
            raise ValueError("invalid ports")
        if sum(data["event_counts"].values()) > 10000:
            raise ValueError("event limit")
    elif module in {"crypto", "pqc"}:
        from .crypto_tests import validate_classical, validate_pqc
        (validate_classical if module == "crypto" else validate_pqc)(data)
    else:
        raise ValueError("unsupported module")
    return data


@dataclass(frozen=True)
class Report:
    module: str
    provenance: str
    json_bytes: bytes
    html_bytes: bytes

    def __post_init__(self):
        if self.provenance not in {"demo", "local"} or not 0 < len(self.json_bytes) <= MAX_JSON or not 0 < len(self.html_bytes) <= MAX_HTML:
            raise ValueError("invalid report size or provenance")
        self.data  # validate on creation

    @property
    def data(self):
        decoded = json.loads(self.json_bytes, object_pairs_hook=_unique_object,
                             parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON value")))
        return validate(decoded, self.module)

    @classmethod
    def from_directory(cls, directory, module):
        return cls(module, "local", read_regular(directory / "report.json", MAX_JSON),
                   read_regular(directory / "report.html", MAX_HTML))

    def export(self, folder: Path):
        """Exclusive new directory; exports original bytes, never overwrite."""
        folder.mkdir(mode=0o700, parents=False, exist_ok=False)
        try:
            for name, payload in (("report.json", self.json_bytes), ("report.html", self.html_bytes)):
                with (folder / name).open("xb") as target:
                    target.write(payload)
        except BaseException:
            shutil.rmtree(folder)
            raise


class _Pre(HTMLParser):
    """Extract only preformatted text from a fixed published demo artifact."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.value = []
        self.inside = False

    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self.inside = True

    def handle_endtag(self, tag):
        if tag == "pre":
            self.inside = False

    def handle_data(self, data):
        if self.inside:
            self.value.append(data)


def load_demo(key, root=None):
    module, filename = DEMO_FILES[key]
    from .bundle import root as bundle_root
    root = Path(root) if root is not None else bundle_root()
    raw = read_regular(root / "docs" / "assets" / "examples" / filename, MAX_HTML)
    parser = _Pre()
    parser.feed(raw.decode("utf-8"))
    content = "".join(parser.value).encode("utf-8")
    return Report(module, "demo", content, raw)
