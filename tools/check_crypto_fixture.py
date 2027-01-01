"""Verify identifiers in a disposable, signed synthetic APK; never publish it."""
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

SOURCE = '''package org.privatgram.toolkit.synthetic;
public final class CryptoInventoryFixture {
  public static String[] indicators() {
    return new String[] { "ML-KEM-768", "ML-DSA-65", "SLH-DSA", "Kyber", "MD5",
      "NotAES", "ML-KEM-768-extra", "synthetic-private-marker" };
  }
  public static javax.crypto.Cipher unusedReference() throws Exception {
    return javax.crypto.Cipher.getInstance("AES/ECB/NoPadding");
  }
}
'''


def main():
    apk, sdk, analyzer, signer, report = map(Path, sys.argv[1:])
    jdk = Path(os.environ["JAVA_HOME"]) / "bin"
    suffix = ".exe" if os.name == "nt" else ""
    java, javac, keytool = (str(jdk / (name + suffix)) for name in ("java", "javac", "keytool"))
    build = sdk / "build-tools" / "35.0.0" / "lib"
    with tempfile.TemporaryDirectory(prefix="pst-crypto-fixture-") as folder:
        temp = Path(folder)
        source = temp / "CryptoInventoryFixture.java"
        source.write_text(SOURCE, encoding="utf-8")
        subprocess.run([javac, "--release", "8", "-d", str(temp), str(source)], check=True)
        clazz = temp / "org/privatgram/toolkit/synthetic/CryptoInventoryFixture.class"
        subprocess.run([java, "-cp", str(build / "d8.jar"), "com.android.tools.r8.D8",
                        "--min-api", "26", "--output", str(temp), str(clazz)], check=True)
        unsigned, signed = temp / "fixture-unsigned.apk", temp / "fixture-signed.apk"
        with zipfile.ZipFile(apk) as original, zipfile.ZipFile(unsigned, "w") as fixture:
            existing = set(original.namelist())
            i = 2
            while f"classes{i}.dex" in existing:
                i += 1
            for item in original.infolist():
                if re.fullmatch(r"META-INF/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC))", item.filename, re.I):
                    continue
                fixture.writestr(item, original.read(item))
            dex_name = f"classes{i}.dex"
            fixture.write(temp / "classes.dex", dex_name, compress_type=zipfile.ZIP_DEFLATED)
        key = temp / "synthetic.p12"
        password = "fixture-only-password"
        subprocess.run([keytool, "-genkeypair", "-noprompt", "-alias", "fixture", "-keyalg", "RSA",
                        "-keysize", "2048", "-validity", "1", "-dname", "CN=PST Synthetic Test Only",
                        "-storetype", "PKCS12", "-keystore", str(key), "-storepass", password,
                        "-keypass", password], check=True)
        subprocess.run([java, "-jar", str(build / "apksigner.jar"), "sign", "--ks", str(key),
                        "--ks-pass", "pass:" + password, "--key-pass", "pass:" + password,
                        "--out", str(signed), str(unsigned)], check=True)
        destination = report / "crypto-fixture"
        subprocess.run([sys.executable, "-m", "inspector", str(signed), "--apkanalyzer", str(analyzer),
                        "--apksigner", str(signer), "--output-dir", str(destination)], check=True)
        raw = (destination / "report.json").read_text(encoding="utf-8")
        crypto = json.loads(raw)["crypto_inventory"]
        found = {(f["kind"], f["identifier"]) for f in crypto["findings"] if f["entry"] == dex_name}
        expected = {("algorithm_string_id", name) for name in
                    ("ML-KEM-768", "ML-DSA-65", "SLH-DSA", "Kyber", "MD5", "AES/ECB/NoPadding")}
        expected.add(("crypto_method_id", "Ljavax/crypto/Cipher;->getInstance"))
        if (not expected <= found or crypto["coverage"] != "limited_identifier_inventory"
                or crypto["pqc_status"] != "static_indicators_found" or crypto["runtime_use"] != "not_assessed"
                or any(x in raw for x in ("NotAES", "ML-KEM-768-extra", "synthetic-private-marker"))):
            raise SystemExit("Signed synthetic crypto fixture failed")
        print("Signed synthetic APK: exact PQC/legacy indicators, API reference, negative matches and no runtime claim verified")


if __name__ == "__main__":
    main()
