"""Synthetic format fixtures; none is executed or loaded."""
import hashlib
import json
from pathlib import Path
import random
import struct
import tempfile
import unittest
from unittest.mock import patch

from inspector.android import ScanError
from inspector.desktop import inspect_desktop, parse_binary
from inspector.desktop_cli import main, desktop_html


def pe_fixture(bits=64, first_lib=b"BCRYPT.DLL", cert=False):
    data = bytearray(0x600 + (8 if cert else 0))
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    opt, size = 0x98, 240 if bits == 64 else 224
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664 if bits == 64 else 0x14c, 1, 0, 0, 0, size, 2)
    struct.pack_into("<H", data, opt, 0x20b if bits == 64 else 0x10b)
    struct.pack_into("<I", data, opt+60, 0x200)
    struct.pack_into("<H", data, opt+70, 0x4140)
    dd = 112 if bits == 64 else 96
    struct.pack_into("<I", data, opt+dd-4, 16)
    struct.pack_into("<II", data, opt+dd+8, 0x1000, 60)
    if cert:
        struct.pack_into("<II", data, opt+dd+32, 0x600, 8)
        struct.pack_into("<IHH", data, 0x600, 8, 0x200, 2)
    struct.pack_into("<IIII", data, opt+size+8, 0x400, 0x1000, 0x400, 0x200)
    struct.pack_into("<IIIII", data, 0x200, 0x10c0, 0, 0, 0x1060, 0x10c0)
    struct.pack_into("<IIIII", data, 0x214, 0x10e0, 0, 0, 0x1090, 0x10e0)
    data[0x260:0x260+len(first_lib)+1] = first_lib+b"\0"
    data[0x290:0x29c] = b"winhttp.dll\0"
    fmt = "<QQQ" if bits == 64 else "<III"
    struct.pack_into(fmt, data, 0x2c0, 0x1120, (1 << (bits-1)) | 1, 0)
    struct.pack_into(fmt, data, 0x2e0, 0x1160, 0, 0)
    name = b"BCryptGenRandom\0"
    data[0x322:0x322+len(name)] = name
    name = b"WinHttpOpen\0"
    data[0x362:0x362+len(name)] = name
    return bytes(data)


def elf_fixture(bits=64, endian="<", name=b"libcrypto.so.3"):
    data = bytearray(0x300)
    data[:7] = b"\x7fELF"+bytes([1 if bits == 32 else 2, 1 if endian == "<" else 2, 1])
    eh, width = (52, 32) if bits == 32 else (64, 56)
    fmt = endian + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH")
    struct.pack_into(fmt, data, 16, 3, 62 if bits == 64 else 3, 1, 0, eh, 0, 0, eh, width, 2, 0, 0, 0)
    dynsize = 4*(8 if bits == 32 else 16)
    if bits == 32:
        struct.pack_into(endian+"IIIIIIII", data, eh, 1, 0, 0x1000, 0, len(data), len(data), 4, 0x1000)
        struct.pack_into(endian+"IIIIIIII", data, eh+width, 2, 0x100, 0x1100, 0, dynsize, dynsize, 4, 4)
    else:
        struct.pack_into(endian+"IIQQQQQQ", data, eh, 1, 4, 0, 0x1000, 0, len(data), len(data), 0x1000)
        struct.pack_into(endian+"IIQQQQQQ", data, eh+width, 2, 4, 0x100, 0x1100, 0, dynsize, dynsize, 8)
    fmt = endian+("iI" if bits == 32 else "qQ")
    for i,(tag,val) in enumerate(((1,1),(5,0x1200),(10,len(name)+2),(0,0))):
        struct.pack_into(fmt, data, 0x100+i*struct.calcsize(fmt), tag,val)
    data[0x201:0x201+len(name)+1] = name+b"\0"
    return bytes(data)


def mach_fixture(name=b"@rpath/libssl.3.dylib", machine=0x01000007, signed=False):
    size = (24+len(name)+1+7)//8*8
    data = bytearray(32+size+(24 if signed else 0))
    data[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<IIIIII", data, 4, machine, 0, 2, 2 if signed else 1, size+(16 if signed else 0), 0)
    struct.pack_into("<IIIIII", data, 32, 0xc, size, 24, 0, 0, 0)
    data[56:56+len(name)+1] = name+b"\0"
    if signed:
        struct.pack_into("<IIII", data, 32+size, 0x1d, 16, 32+size+16, 8)
    return bytes(data)


class DesktopTests(unittest.TestCase):
    def test_pe32_and_pe64(self):
        for bits in (32,64):
            r = parse_binary(pe_fixture(bits))
            self.assertEqual((r["format"], r["bits"], r["libraries_count"], r["ordinal_import_count"]), ("PE",bits,2,1))
            self.assertEqual({f["identifier"] for f in r["findings"]}, {"bcrypt.dll","winhttp.dll","BCryptGenRandom","WinHttpOpen"})
            self.assertTrue(r["declared_flags"]["nx_compatible"])

    def test_pe_lookalike_not_matching(self):
        r = parse_binary(pe_fixture(first_lib=b"bcrypt.dll.fake"))
        self.assertEqual({f["identifier"] for f in r["findings"]}, {"winhttp.dll", "WinHttpOpen"})

    def test_pe_telemetry_name_is_only_library_evidence(self):
        r = parse_binary(pe_fixture(first_lib=b"sentry.dll"))
        f = next(x for x in r["findings"] if x["identifier"] == "sentry.dll")
        self.assertEqual(f["kind"], "pe_import_library")
        self.assertEqual(f["family"], "telemetry_related_name")
        self.assertNotIn("BCryptGenRandom", {x["identifier"] for x in r["findings"]})

    def test_pe_bound_iat_not_ascribed_symbols(self):
        x = bytearray(pe_fixture()); struct.pack_into("<II", x, 0x200, 0, 1)
        r = parse_binary(x)
        self.assertEqual(r["coverage"], "partial_bound_imports")
        self.assertNotIn("BCryptGenRandom", {f["identifier"] for f in r["findings"]})

    def test_pe_import_limit(self):
        with patch("inspector.desktop.MAX_IMPORTS", 1):
            with self.assertRaisesRegex(ScanError, "symbol limit"): parse_binary(pe_fixture())

    def test_certificate_declaration_not_verified(self):
        r = parse_binary(pe_fixture(cert=True))
        self.assertEqual(r["signature"], {"status":"certificate_table_declared", "verified":False})

    def test_pe_invalid_rva(self):
        x = bytearray(pe_fixture()); struct.pack_into("<I", x, 0x20c, 0xffffffff)
        with self.assertRaises(ScanError): parse_binary(x)

    def test_pe_unterminated_import_directory(self):
        x = bytearray(pe_fixture()); struct.pack_into("<I", x, 0x98+112+12, 40)
        with self.assertRaisesRegex(ScanError, "unterminated"): parse_binary(x)

    def test_pe_truncated_optional_header(self):
        x = bytearray(pe_fixture()); struct.pack_into("<H", x, 0x94, 10)
        with self.assertRaises(ScanError): parse_binary(x)

    def test_elf_32_64_and_endian(self):
        for bits in (32,64):
            for endian in ("<", ">"):
                r = parse_binary(elf_fixture(bits, endian))
                self.assertEqual(r["bits"], bits)
                self.assertEqual(r["findings"][0]["identifier"], "libcrypto")

    def test_elf_unmapped_strtab(self):
        x = bytearray(elf_fixture()); struct.pack_into("<Q", x, 0x118, 0xffffff)
        with self.assertRaisesRegex(ScanError, "unmapped"): parse_binary(x)

    def test_elf_unknown_name_not_exported(self):
        r = parse_binary(elf_fixture(name=b"/private/synthetic-secret/libcrypto.so.fake"))
        self.assertEqual(r["findings"], [])
        self.assertNotIn("synthetic-secret", json.dumps(r))

    def test_elf_missing_dynamic_terminator(self):
        x = bytearray(elf_fixture()); struct.pack_into("<q", x, 0x130, 8)
        with self.assertRaisesRegex(ScanError, "unterminated"): parse_binary(x)

    def test_mach_thin_and_signature_declaration(self):
        r = parse_binary(mach_fixture(signed=True))
        self.assertEqual(r["findings"][0]["identifier"], "libssl")
        self.assertFalse(r["signature"]["verified"])
        self.assertEqual(r["signature"]["status"], "code_signature_command_declared")

    def test_mach_invalid_command_size(self):
        x = bytearray(mach_fixture()); struct.pack_into("<I", x, 36, 0)
        with self.assertRaisesRegex(ScanError, "command size"): parse_binary(x)

    def test_mach_universal(self):
        a, b = mach_fixture(), mach_fixture(b"@rpath/liboqs.dylib", machine=0x0100000c)
        offset_a, offset_b = 64, 256
        data = bytearray(offset_b+len(b))
        struct.pack_into(">4sI", data, 0, b"\xca\xfe\xba\xbe", 2)
        struct.pack_into(">IIIII", data, 8, 0x01000007, 0, offset_a, len(a), 3)
        struct.pack_into(">IIIII", data, 28, 0x0100000c, 0, offset_b, len(b), 3)
        data[offset_a:offset_a+len(a)] = a; data[offset_b:offset_b+len(b)] = b
        r = parse_binary(bytes(data))
        self.assertEqual(len(r["slices"]),2)
        self.assertEqual(r["findings"][1]["file_offset"], offset_b+56)
        self.assertEqual(r["findings"][1]["family"], "pqc_library_name")
        struct.pack_into(">I", data, 36, offset_a)
        with self.assertRaisesRegex(ScanError, "overlapping"): parse_binary(bytes(data))

    def test_unrecognized_and_truncated_files(self):
        for raw in (b"", b"not an executable", b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
            with self.assertRaises(ScanError): parse_binary(raw)

    def test_malformed_mutations_do_not_escape_parser_errors(self):
        rng = random.Random(20270101)
        for original in (pe_fixture(), elf_fixture(), mach_fixture()):
            for _ in range(100):
                x = bytearray(original)
                for _ in range(3):
                    x[rng.randrange(len(x))] = rng.randrange(256)
                try:
                    parse_binary(bytes(x))
                except ScanError:
                    pass

    def test_file_size_limit(self):
        with patch("inspector.desktop.MAX_FILE", 10):
            with self.assertRaisesRegex(ScanError, "size limit"): parse_binary(pe_fixture())

    def test_cli_digest_reports_and_no_clobber(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); source = root/"fixture.exe"; source.write_bytes(pe_fixture()); out = root/"out"
            self.assertEqual(main([str(source), "--output-dir", str(out)]),0)
            r = json.loads((out/"report.json").read_text())
            self.assertEqual(r["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertIn("actual_tracking", r["not_assessed"])
            self.assertIn("not executed", (out/"report.html").read_text())
            self.assertEqual(main([str(source), "--output-dir", str(out)]),2)

    def test_html_escaping(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"file"; p.write_bytes(pe_fixture())
            r = inspect_desktop(p); r["binary"]["findings"][0]["identifier"] = "<script>"
            self.assertNotIn("<script>", desktop_html(r)); self.assertIn("&lt;script&gt;", desktop_html(r))

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"file"; p.write_bytes(pe_fixture()); link = Path(d)/"link"
            try: link.symlink_to(p)
            except OSError: self.skipTest("symlink not available")
            with self.assertRaises(ScanError): inspect_desktop(link)


if __name__ == "__main__":
    unittest.main()
