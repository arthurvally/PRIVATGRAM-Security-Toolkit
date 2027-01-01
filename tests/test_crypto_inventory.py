"""Synthetic DEX identifier tables; actual signed APK is checked in SDK CI."""
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import zipfile

from inspector.crypto import DexUnsupported, dex_identifiers, inventory_crypto


def synthetic_dex(strings=(), types=(), methods=()):
    # Table-only fixture: not a runnable or installable DEX. Positions are
    # explicit so malformed references can be tested without a compiler.
    s = list(dict.fromkeys([*strings, *types, *(name for _, name in methods), "V"]))
    t = list(dict.fromkeys([*types, *(owner for owner, _ in methods), "V"]))
    s = list(dict.fromkeys([*s, *t]))
    so = 112
    to = so + len(s) * 4
    po = to + len(t) * 4
    mo = po + 12
    start = mo + len(methods) * 8
    data = bytearray(start)
    data[:8] = b"dex\n035\0"
    def pair(pos, n, off):
        struct.pack_into("<II", data, pos, n, off if n else 0)
    pair(56, len(s), so)
    pair(64, len(t), to)
    pair(72, 1, po)
    pair(88, len(methods), mo)
    for i, value in enumerate(s):
        raw = value.encode("ascii")
        struct.pack_into("<I", data, so + 4*i, len(data))
        data.extend(bytes([len(raw)]) + raw + b"\0")
    for i, value in enumerate(t):
        struct.pack_into("<I", data, to + 4*i, s.index(value))
    struct.pack_into("<III", data, po, s.index("V"), t.index("V"), 0)
    for i, (owner, name) in enumerate(methods):
        struct.pack_into("<HHI", data, mo + i*8, t.index(owner), 0, s.index(name))
    struct.pack_into("<III", data, 32, len(data), 112, 0x12345678)
    pair(104, len(data) - start, start)
    return bytes(data)


class CryptoInventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.apk = Path(self.tmp.name) / "sample.apk"

    def apk_with(self, entries):
        with zipfile.ZipFile(self.apk, "w") as z:
            for name, data in entries:
                z.writestr(name, data)
        return inventory_crypto(self.apk)

    def test_algorithm_literals_and_api_are_separate(self):
        r = dex_identifiers(synthetic_dex(["AES/GCM/NoPadding", "HmacSHA256", "SHA-256"],
            methods=[("Ljavax/crypto/Cipher;", "getInstance"), ("Ljavax/crypto/Mac;", "doFinal")]))
        self.assertEqual({x["identifier"] for x in r if x["kind"] == "algorithm_string_id"},
                         {"AES/GCM/NoPadding", "HmacSHA256", "SHA-256"})
        self.assertEqual({x["identifier"] for x in r if x["kind"] == "crypto_method_id"},
                         {"Ljavax/crypto/Cipher;->getInstance", "Ljavax/crypto/Mac;->doFinal"})
        self.assertTrue(all(x["review"] == "reference_only" for x in r if x["kind"] == "crypto_method_id"))

    def test_pqc_and_prestandard_not_equated(self):
        r = self.apk_with([("classes.dex", synthetic_dex(["ML-KEM-768", "ML-DSA-65", "SLH-DSA", "Kyber"]))])
        self.assertEqual(r["pqc_status"], "static_indicators_found")
        self.assertEqual(r["runtime_use"], "not_assessed")
        self.assertIn("pqc_correctness", r["not_assessed"])
        self.assertEqual(next(f for f in r["findings"] if f["identifier"] == "Kyber")["family"], "pqc_prestandard")

    def test_false_positive_and_no_secret_export(self):
        r = self.apk_with([("classes.dex", synthetic_dex(["NotAES", "ML-KEM-768-extra", "private-secret-123"],
            methods=[("Lcom/example/FakeCipher;", "getInstance")]))])
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["pqc_status"], "not_established")
        self.assertNotIn("private-secret-123", str(r))

    def test_provider_type_and_native_name(self):
        r = self.apk_with([("classes.dex", synthetic_dex(["AndroidKeyStore"],
            types=["Lorg/bouncycastle/pqc/crypto/mlkem/MLKEMParameters;"])), ("lib/arm64-v8a/liboqs.so", b"not executable"),
            ("assets/libcrypto.so", b"unrelated")])
        self.assertEqual(r["native_library_name_indicators"], ["liboqs.so"])
        self.assertEqual({f["kind"] for f in r["findings"]}, {"provider_string_id", "library_type_id"})

    def test_legacy_context_not_verdict(self):
        r = dex_identifiers(synthetic_dex(["MD5", "DES", "AES/ECB/NoPadding"]))
        self.assertEqual({f["review"] for f in r}, {"review_legacy_context", "review_legacy", "review_mode"})

    def test_multidex_and_deterministic(self):
        entries = [("classes2.dex", synthetic_dex(["Ed25519"])), ("classes.dex", synthetic_dex(["AES"]))]
        r = self.apk_with(entries)
        self.assertEqual(r, self.apk_with(list(reversed(entries))))
        self.assertEqual([f["entry"] for f in r["findings"]], ["classes.dex", "classes2.dex"])

    def test_unsupported_version_partial(self):
        unsupported = synthetic_dex(["ML-KEM"]).replace(b"dex\n035\0", b"dex\n041\0", 1)
        r = self.apk_with([("classes.dex", unsupported), ("classes2.dex", synthetic_dex(["AES"]))])
        self.assertEqual(r["coverage"], "partial_or_unavailable")
        self.assertEqual(r["pqc_status"], "not_established")
        self.assertEqual([f["identifier"] for f in r["findings"]], ["AES"])

    def test_invalid_table_range(self):
        raw = bytearray(synthetic_dex(["AES"]))
        struct.pack_into("<I", raw, 60, len(raw) + 4)
        with self.assertRaises(DexUnsupported):
            dex_identifiers(bytes(raw))

    def test_invalid_string_offset(self):
        raw = bytearray(synthetic_dex(["AES"]))
        struct.pack_into("<I", raw, 112, 0)
        with self.assertRaises(DexUnsupported):
            dex_identifiers(bytes(raw))

    def test_invalid_method_reference(self):
        raw = bytearray(synthetic_dex(methods=[("Ljavax/crypto/Cipher;", "getInstance")]))
        mo = struct.unpack_from("<I", raw, 92)[0]
        struct.pack_into("<I", raw, mo + 4, 0xffffffff)
        with self.assertRaises(DexUnsupported):
            dex_identifiers(bytes(raw))

    def test_no_dex(self):
        r = self.apk_with([("assets/anything", b"ML-KEM")])
        self.assertEqual(r["coverage"], "no_dex_entries")
        self.assertEqual(r["findings"], [])

    def test_resource_limits(self):
        with patch("inspector.crypto.MAX_DEX_FILES", 1):
            r = self.apk_with([("classes.dex", synthetic_dex(["AES"])), ("classes2.dex", synthetic_dex(["ML-KEM"]))])
        self.assertEqual(r["dex_files_omitted_by_count_limit"], 1)
        self.assertEqual(r["coverage"], "partial_or_unavailable")
        with patch("inspector.crypto.MAX_TOTAL_DEX", 1):
            r = self.apk_with([("classes.dex", synthetic_dex(["AES"]))])
        self.assertEqual(r["dex_files"][0]["reason"], "resource_limit")
        self.assertEqual(r["findings"], [])


if __name__ == "__main__":
    unittest.main()
