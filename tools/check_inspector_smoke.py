"""Fail CI if the real-SDK inspector report does not match the tested APK."""
import hashlib
import json
from pathlib import Path
import re
import sys


def main():
    apk, folder = map(Path, sys.argv[1:])
    r = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    checks = [
        r["schema"] == "pst-android-inspection-v2",
        r["mode"] == "static_local",
        r["sha256"] == hashlib.sha256(apk.read_bytes()).hexdigest(),
        r["size_bytes"] == apk.stat().st_size,
        r["signature"]["status"] == "verified",
        bool(r["signature"]["signer_sha256"]),
        all(re.fullmatch(r"[0-9a-f]{64}", value) for value in r["signature"]["signer_sha256"]),
        r["signature"]["publisher_identity"] == "not_verified",
        r["manifest"]["package"] == "org.privatgram.toolkit",
        r["manifest"]["debuggable_explicit"] is True,
        r["archive"]["dex_files"] > 0,
        r["sdk_coverage"] == "limited_prefix_inventory",
        "actual_data_collection" in r["not_assessed"],
        any(o["rule_id"] == "PST-BUILD-001" for o in r["observations"]),
        (folder / "report.html").is_file(),
    ]
    crypto = r["crypto_inventory"]
    observed = {(f["kind"], f["identifier"]) for f in crypto["findings"]}
    checks += [crypto["coverage"] == "limited_identifier_inventory",
               crypto["runtime_use"] == "not_assessed",
               ("algorithm_string_id", "HmacSHA256") in observed,
               ("algorithm_string_id", "AES/GCM/NoPadding") in observed,
               ("crypto_method_id", "Ljavax/crypto/Cipher;->getInstance") in observed,
               ("crypto_method_id", "Ljavax/crypto/Mac;->getInstance") in observed,
               crypto["pqc_status"] == "not_established",
               "Cryptographic identifiers" in (folder / "report.html").read_text(encoding="utf-8")]
    if not all(checks):
        raise SystemExit("Android Inspector SDK smoke failed")
    print("Android Inspector SDK smoke: signature, package, digest, DEX inventory, report and limitations verified")
    print("Crypto inventory smoke: AES-GCM, HMAC and independent API references identified; runtime/PQC not established")


if __name__ == "__main__":
    main()
