"""Bounded, offline PE/ELF/Mach-O metadata inspection; never load or execute a file."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
import struct

from .android import ScanError

MAX_FILE = 64 * 1024 * 1024
MAX_TABLE = 16 * 1024 * 1024
MAX_LIBRARIES = 256
MAX_IMPORTS = 8192
MAX_NAME = 512
MAX_COMMANDS = 4096
MAX_SLICES = 8
CATALOG = "2027.01-desktop-1"

# Exact import names, not executable instructions or arbitrary string matches.
PE_APIS = {
    "bcrypt.dll": {"BCryptEncrypt": "crypto", "BCryptDecrypt": "crypto", "BCryptGenRandom": "crypto",
                   "BCryptOpenAlgorithmProvider": "crypto", "BCryptSignHash": "crypto", "BCryptVerifySignature": "crypto"},
    "ncrypt.dll": {"NCryptEncrypt": "crypto", "NCryptSignHash": "crypto", "NCryptOpenStorageProvider": "crypto"},
    "crypt32.dll": {"CryptProtectData": "crypto", "CryptUnprotectData": "crypto", "CryptVerifyMessageSignature": "crypto"},
    "winhttp.dll": {"WinHttpOpen": "network", "WinHttpConnect": "network", "WinHttpSendRequest": "network"},
    "wininet.dll": {"InternetOpenW": "network", "InternetOpenA": "network", "InternetOpenUrlW": "network", "HttpSendRequestW": "network"},
    "ws2_32.dll": {"connect": "network", "send": "network", "getaddrinfo": "network"},
    "advapi32.dll": {"CryptEncrypt": "crypto", "CryptGenRandom": "crypto", "GetUserNameW": "identity_access"},
    "kernel32.dll": {"GetComputerNameW": "identity_access", "GetComputerNameExW": "identity_access"},
}
PE_LIBS = {"bcrypt.dll": "crypto", "ncrypt.dll": "crypto", "crypt32.dll": "crypto", "libcrypto-3-x64.dll": "crypto",
           "libssl-3-x64.dll": "crypto", "libcrypto-3.dll": "crypto", "libssl-3.dll": "crypto",
           "libsodium.dll": "crypto", "liboqs.dll": "pqc_library_name",
           "winhttp.dll": "network", "wininet.dll": "network", "ws2_32.dll": "network",
           "sentry.dll": "telemetry_related_name", "crashpad_client.dll": "diagnostics_related_name"}
UNIX_LIBS = {"libcrypto": "crypto", "libssl": "crypto", "libsodium": "crypto", "libgcrypt": "crypto",
             "libgnutls": "crypto", "liboqs": "pqc_library_name", "libcurl": "network",
             "libsentry": "telemetry_related_name", "libcrashpad_client": "diagnostics_related_name"}


def require(ok, message):
    if not ok:
        raise ScanError(message)


def check_range(data, offset, size):
    require(0 <= offset <= len(data) and 0 <= size <= len(data) - offset, "invalid binary offset or size")


def unpack(data, fmt, offset):
    check_range(data, offset, struct.calcsize(fmt))
    return struct.unpack_from(fmt, data, offset)


def cstring(data, offset, end):
    require(0 <= offset < end <= len(data), "invalid string range")
    stop = data.find(b"\0", offset, min(end, offset + MAX_NAME + 1))
    require(stop >= 0 and stop > offset, "invalid or oversized binary identifier")
    # Only catalog matches are returned; non-ASCII names cannot match.
    return data[offset:stop].decode("ascii", errors="replace")


def mapped(data, segments, address, size):
    # segments = (virtual start, file-backed size, file offset).
    found = [(off + address - start, off + length) for start, length, off in segments
             if start <= address and size <= length - (address - start)]
    require(len(found) == 1, "unmapped or ambiguous binary address")
    check_range(data, found[0][0], size)
    return found[0]


def unix_indicator(name, fmt):
    basename = name.rsplit("/", 1)[-1]
    if fmt == "Mach-O" and name in ("/System/Library/Frameworks/Security.framework/Versions/A/Security",
                                  "/System/Library/Frameworks/Security.framework/Security"):
        return "Security.framework", "crypto"
    pattern = r"(lib[a-z0-9_]+)\.so(?:\.[0-9]+){0,4}" if fmt == "ELF" else r"(lib[a-z0-9_]+)(?:\.[0-9]+){0,4}\.dylib"
    match = re.fullmatch(pattern, basename)
    if match and match.group(1) in UNIX_LIBS:
        return match.group(1), UNIX_LIBS[match.group(1)]
    return None


def evidence(kind, identifier, family, offset, **extra):
    return dict(kind=kind, identifier=identifier, family=family, file_offset=offset, **extra)


def parse_pe(data):
    pe, = unpack(data, "<I", 0x3c)
    require(pe >= 64 and data[pe:pe+4] == b"PE\0\0", "invalid PE signature")
    machine, count, _, _, _, opt_size, file_flags = unpack(data, "<HHIIIHH", pe+4)
    require(0 < count <= 96, "invalid PE section count")
    opt = pe+24
    check_range(data, opt, opt_size + count*40)
    magic, = unpack(data, "<H", opt)
    require(magic in (0x10b, 0x20b), "unsupported PE optional header")
    bits = 32 if magic == 0x10b else 64
    dd = 96 if bits == 32 else 112
    require(opt_size >= dd, "truncated PE optional header")
    headers, = unpack(data, "<I", opt+60)
    require(opt+opt_size+count*40 <= headers <= len(data), "invalid PE header size")
    dll_flags, = unpack(data, "<H", opt+70)
    directories, = unpack(data, "<I", opt+dd-4)
    require(directories <= (opt_size-dd)//8, "truncated PE data directories")
    def directory(i):
        return unpack(data, "<II", opt+dd+i*8) if i < directories else (0, 0)
    segments = [(0, headers, 0)]
    for i in range(count):
        _, va, raw_size, raw = unpack(data, "<IIII", opt+opt_size+i*40+8)
        if raw_size:
            require(raw >= headers and va >= headers, "PE section overlaps headers")
            check_range(data, raw, raw_size)
            segments.append((va, raw_size, raw))
    cert, cert_size = directory(4)  # PE certificate directory uses file offset, not RVA.
    require(bool(cert) == bool(cert_size), "invalid PE certificate directory")
    if cert_size:
        check_range(data, cert, cert_size)
        require(cert % 8 == 0 and cert_size >= 8, "invalid PE certificate range")
    imports, imp_size = directory(1)
    require(bool(imports) == bool(imp_size), "invalid PE import directory")
    findings = []
    libs = names = ordinals = 0
    partial = False
    if imports:
        require(20 <= imp_size <= MAX_TABLE, "invalid PE import table size")
        base, _ = mapped(data, segments, imports, imp_size)
        terminated = False
        for pos in range(base, base+imp_size-19, 20):
            original, stamp, forward, lib_rva, first = unpack(data, "<IIIII", pos)
            if not any((original, stamp, forward, lib_rva, first)):
                terminated = True
                break
            libs += 1
            require(libs <= MAX_LIBRARIES and lib_rva and first, "invalid or oversized PE imports")
            off, end = mapped(data, segments, lib_rva, 1)
            lib = cstring(data, off, end).lower()
            if lib in PE_LIBS:
                findings.append(evidence("pe_import_library", lib, PE_LIBS[lib], off))
            if not original and stamp:
                partial = True  # Bound IAT is not a trustworthy name table.
                continue
            rva = original or first
            width, fmt = (4, "<I") if bits == 32 else (8, "<Q")
            off, end = mapped(data, segments, rva, width)
            while True:
                require(off+width <= end, "unterminated PE thunk table")
                thunk, = unpack(data, fmt, off)
                off += width
                if not thunk:
                    break
                names += 1
                require(names <= MAX_IMPORTS, "PE import symbol limit")
                if thunk & (1 << (bits-1)):
                    ordinals += 1
                    continue
                addr, limit = mapped(data, segments, thunk, 3)
                symbol = cstring(data, addr+2, limit)
                if symbol in PE_APIS.get(lib, {}):
                    findings.append(evidence("pe_import_symbol", symbol, PE_APIS[lib][symbol], addr+2, library=lib))
        require(terminated, "unterminated PE import directory")
    return {"format": "PE", "bits": bits, "machine": machine, "sections": count,
            "file_kind": "dll" if file_flags & 0x2000 else "image", "libraries_count": libs,
            "import_entries_count": names, "ordinal_import_count": ordinals,
            "delay_import_directory_declared": any(directory(13)),
            "coverage": "partial_bound_imports" if partial else "limited_normal_import_inventory",
            "signature": {"status": "certificate_table_declared" if cert_size else "no_certificate_table_declared", "verified": False},
            "declared_flags": {"dynamic_base": bool(dll_flags & 0x40), "nx_compatible": bool(dll_flags & 0x100),
                               "guard_cf": bool(dll_flags & 0x4000)}, "findings": findings}


def parse_elf(data):
    require(len(data) >= 16 and data[4] in (1, 2) and data[5] in (1, 2) and data[6] == 1, "unsupported ELF identification")
    bits = 32 if data[4] == 1 else 64
    endian = "<" if data[5] == 1 else ">"
    h = unpack(data, endian + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH"), 16)
    kind, machine, version, _, phoff, _, _, ehsize, phsize, count, *_ = h
    require(kind in (2, 3) and version == 1 and ehsize == (52 if bits == 32 else 64), "unsupported ELF image type")
    width = 32 if bits == 32 else 56
    require(0 < count <= 256 and phsize == width and phoff >= ehsize, "unsupported ELF program header table")
    check_range(data, phoff, count*width)
    loads, dynamics = [], []
    for i in range(count):
        p = unpack(data, endian + ("IIIIIIII" if bits == 32 else "IIQQQQQQ"), phoff+i*width)
        if bits == 32:
            t, off, va, _, size, mem, _, _ = p
        else:
            t, _, off, va, _, size, mem, _ = p
        if t in (1, 2):
            require(size <= mem, "invalid ELF segment size")
            check_range(data, off, size)
            if t == 1:
                loads.append((va, size, off))
            else:
                dynamics.append((off, size))
    require(bool(loads) and len(dynamics) <= 1, "unsupported ELF load layout")
    findings, needed = [], []
    if dynamics:
        off, size = dynamics[0]
        fmt = endian + ("iI" if bits == 32 else "qQ")
        step = struct.calcsize(fmt)
        require(0 < size <= MAX_TABLE and size % step == 0 and size//step <= MAX_COMMANDS, "invalid ELF dynamic table size")
        tags = {}
        terminated = False
        for pos in range(off, off+size, step):
            tag, val = unpack(data, fmt, pos)
            if tag == 0:
                terminated = True
                break
            if tag == 1:
                needed.append(val)
                require(len(needed) <= MAX_LIBRARIES, "ELF dependency limit")
            elif tag in (5, 10):
                require(tag not in tags, "duplicate ELF string table tag")
                tags[tag] = val
        require(terminated, "unterminated ELF dynamic table")
        if needed:
            require(5 in tags and 0 < tags.get(10, 0) <= MAX_TABLE, "missing or oversized ELF string table")
            base, _ = mapped(data, loads, tags[5], tags[10])
            for index in needed:
                name = cstring(data, base+index, base+tags[10])
                hit = unix_indicator(name, "ELF")
                if hit:
                    findings.append(evidence("elf_dt_needed", *hit, base+index))
    return {"format": "ELF", "bits": bits, "machine": machine, "file_kind": "executable" if kind == 2 else "shared_or_pie",
            "libraries_count": len(needed), "coverage": "limited_dynamic_dependencies" if dynamics else "no_dynamic_segment",
            "signature": {"status": "not_assessed", "verified": False}, "findings": findings}


THIN = {b"\xce\xfa\xed\xfe": ("<", 32), b"\xcf\xfa\xed\xfe": ("<", 64),
        b"\xfe\xed\xfa\xce": (">", 32), b"\xfe\xed\xfa\xcf": (">", 64)}
FAT = {b"\xca\xfe\xba\xbe": (">", 32), b"\xca\xfe\xba\xbf": (">", 64),
       b"\xbe\xba\xfe\xca": ("<", 32), b"\xbf\xba\xfe\xca": ("<", 64)}


def parse_mach(data, origin=0):
    magic = bytes(data[:4])
    require(magic in THIN, "unsupported Mach-O image")
    endian, bits = THIN[magic]
    machine, _, kind, ncmds, size, _ = unpack(data, endian+"IIIIII", 4)
    start = 28 if bits == 32 else 32
    require(kind in (2, 6, 8) and ncmds <= MAX_COMMANDS and size <= MAX_TABLE, "unsupported Mach-O header")
    check_range(data, start, size)
    pos, end = start, start+size
    libs, signed, findings = 0, False, []
    for _ in range(ncmds):
        require(pos+8 <= end, "truncated Mach-O command")
        cmd, length = unpack(data, endian+"II", pos)
        require(length >= 8 and length % (8 if bits == 64 else 4) == 0 and pos+length <= end, "invalid Mach-O command size")
        if cmd in (0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023):
            require(length >= 24, "truncated Mach-O dylib command")
            name_off, = unpack(data, endian+"I", pos+8)
            require(24 <= name_off < length, "invalid Mach-O dylib name offset")
            libs += 1
            require(libs <= MAX_LIBRARIES, "Mach-O dependency limit")
            hit = unix_indicator(cstring(data, pos+name_off, pos+length), "Mach-O")
            if hit:
                findings.append(evidence("mach_o_dylib_command", *hit, origin+pos+name_off))
        elif cmd == 0x1d:
            require(not signed and length >= 16, "invalid Mach-O signature command")
            sig, sigsize = unpack(data, endian+"II", pos+8)
            require(sig >= end and sigsize > 0, "invalid Mach-O signature range")
            check_range(data, sig, sigsize)
            signed = True
        pos += length
    require(pos == end, "inconsistent Mach-O load command size")
    return {"format": "Mach-O", "bits": bits, "machine": machine, "file_kind": {2:"executable",6:"dylib",8:"bundle"}[kind],
            "libraries_count": libs, "coverage": "limited_dylib_commands", "signature": {
                "status": "code_signature_command_declared" if signed else "no_code_signature_command_declared", "verified": False},
            "findings": findings}


def parse_fat(data):
    endian, bits = FAT[bytes(data[:4])]
    count, = unpack(data, endian+"I", 4)
    require(0 < count <= MAX_SLICES, "unsupported universal Mach-O slice count")
    fmt = endian + ("IIIII" if bits == 32 else "IIQQII")
    width = struct.calcsize(fmt)
    end = 8+count*width
    check_range(data, 8, count*width)
    slices, ranges = [], []
    for i in range(count):
        machine, _, off, size, align, *_ = unpack(data, fmt, 8+i*width)
        require(off >= end and size >= 28 and align <= 30 and off % (1 << align) == 0, "invalid universal Mach-O slice")
        check_range(data, off, size)
        require(not any(off < b and a < off+size for a,b in ranges), "overlapping universal Mach-O slices")
        ranges.append((off, off+size))
        part = parse_mach(data[off:off+size], origin=off)
        require(part["machine"] == machine, "universal Mach-O machine mismatch")
        slices.append(dict(part, slice_offset=off, slice_size=size))
    return {"format": "Mach-O universal", "coverage": "limited_dylib_commands_per_slice", "slices": slices,
            "libraries_count": sum(s["libraries_count"] for s in slices),
            "signature": {"status": "see_slice_declarations", "verified": False},
            "findings": [f for s in slices for f in s["findings"]]}


def parse_binary(data):
    require(0 < len(data) <= MAX_FILE, "desktop input exceeds size limit")
    if data.startswith(b"MZ"):
        return parse_pe(data)
    if data.startswith(b"\x7fELF"):
        return parse_elf(data)
    if bytes(data[:4]) in THIN:
        return parse_mach(data)
    if bytes(data[:4]) in FAT:
        return parse_fat(data)
    raise ScanError("unsupported desktop binary format")


def inspect_desktop(path: Path):
    # Read a bounded snapshot into memory, no temporary executable, execution or DLL loading.
    before_path = path.lstat()
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    require(stat.S_ISREG(before_path.st_mode) and not (getattr(before_path, "st_file_attributes", 0) & reparse),
            "input must be a regular file; symlinks and reparse points are unsupported")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as inp:
        before = os.fstat(inp.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_FILE and
                (before.st_dev, before.st_ino) == (before_path.st_dev, before_path.st_ino), "invalid or changed input file")
        data = inp.read(MAX_FILE+1)
        after = os.fstat(inp.fileno())
        require(len(data) == before.st_size and (before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "input changed while reading")
    result = parse_binary(data)
    return {"schema": "pst-desktop-inspection-v1", "mode": "static_local", "catalog_version": CATALOG,
            "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "binary": result,
            "not_assessed": ["publisher_identity", "signature_validity", "runtime_use", "actual_tracking",
                             "network_destinations", "data_collection", "delay_imports", "dynamic_loading",
                             "embedded_or_obfuscated_code", "crypto_parameters", "pqc_protection", "malware_verdict"]}
