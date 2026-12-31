#!/usr/bin/env python3
"""Generate mobile build inputs from validated, public corpus and desktop cores."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from verify import load_suite
from verify_native import frames

SUITES = (
    ("baseline", "fixtures/v1.json"),
    ("edge", "fixtures/edge-cases.json"),
    ("wycheproof-aes", "fixtures/reference/wycheproof-aes-gcm.json"),
    ("wycheproof-hkdf", "fixtures/reference/wycheproof-hkdf-sha256.json"),
)


def build_inputs():
    cases = []
    for suite, path in SUITES:
        cases.extend({**case, "id": f"{suite}:{case['id']}"} for case in load_suite(ROOT / path))
    if len({c["id"] for c in cases}) != len(cases):
        raise ValueError("duplicate qualified mobile ID")
    data = frames(cases).encode("ascii")
    manifest = {
        "version": (ROOT / "VERSION").read_text().strip(),
        "fixture_sha256": hashlib.sha256(data).hexdigest(),
        "total": len(cases),
    }
    return cases, data, manifest


def java_core():
    # One implementation: desktop Java and Android share the same primitive code.
    # Android API 26 lacks java.util.HexFormat; replace only its decoding helper.
    source = (ROOT / "native/Verify.java").read_text()
    core, marker, _ = source.partition("    public static void main(")
    if not marker:
        raise ValueError("Java extraction marker missing")
    for line in ("import java.io.BufferedReader;\n", "import java.io.InputStreamReader;\n",
                 "import java.nio.charset.StandardCharsets;\n", "import java.util.HexFormat;\n"):
        core = core.replace(line, "")
    old = "static byte[] hex(String s) { return HexFormat.of().parseHex(s); }"
    if core.count(old) != 1 or core.count("class Verify {") != 1:
        raise ValueError("Java core extraction changed")
    core = core.replace("class Verify {", "final class VectorCore {").replace(old, """static byte[] hex(String s) {
        if ((s.length() & 1) != 0) throw new IllegalArgumentException("odd hex");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int a = Character.digit(s.charAt(2*i), 16), b = Character.digit(s.charAt(2*i+1), 16);
            if (a < 0 || b < 0) throw new IllegalArgumentException("invalid hex");
            out[i] = (byte)((a << 4) | b);
        }
        return out;
    }""")
    return "package org.privatgram.toolkit;\n\n" + core + "}\n"


def swift_core():
    source = (ROOT / "native/Verify.swift").read_text()
    core, marker, _ = source.partition("while let line = readLine()")
    if not marker:
        raise ValueError("Swift extraction marker missing")
    return core


def main():
    _, data, manifest = build_inputs()
    android = ROOT / "mobile/android/app/src/main/generated"
    ios = ROOT / "mobile/ios/Generated"
    assets = android / "assets"
    package = android / "java/org/privatgram/toolkit"
    for directory in (assets, package, ios):
        directory.mkdir(parents=True, exist_ok=True)
    for directory in (assets, ios):
        (directory / "vectors.tsv").write_bytes(data)
        (directory / "manifest.json").write_text(json.dumps(manifest, sort_keys=True) + "\n")
        (directory / "LICENSE-toolkit.txt").write_bytes((ROOT / "LICENSE").read_bytes())
        (directory / "LICENSE-wycheproof.txt").write_bytes((ROOT / "third_party/wycheproof/LICENSE").read_bytes())
        (directory / "NOTICE.txt").write_text(
            "The bundled fixtures are adapted from C2SP Wycheproof (Apache-2.0), "
            "revision cb2308fa39a7451e03405ef4796d62dc9924d82d.\n"
            "Source: https://github.com/C2SP/wycheproof\n"
            "Adaptations: supported parameter subset; renamed fields, qualified IDs, "
            "deduplication and TSV encoding. Original toolkit: MIT.\n")
    (package / "VectorCore.java").write_text(java_core())
    (ios / "VectorCore.swift").write_text(swift_core())
    print(f"Generated {manifest['total']} public mobile cases, SHA-256 {manifest['fixture_sha256']}")


if __name__ == "__main__":
    main()
