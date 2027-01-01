"""Bounded DEX identifier inventory; evidence of presence, never execution.

Only allowlisted identifiers are emitted. No arbitrary strings, keys, code,
or native binary contents are exported. DEX format: AOSP dex-format.
"""
from __future__ import annotations

import re
import struct
import zipfile
from pathlib import Path

CATALOG_VERSION = "2027.01-crypto-1"
MAX_DEX = 32 * 1024 * 1024
MAX_TOTAL_DEX = 64 * 1024 * 1024
MAX_DEX_FILES = 16
MAX_STRINGS = 200_000
MAX_IDENTIFIER = 128
DEX_NAME = re.compile(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex\Z")

# Canonical identifier -> (family, review classification). Names alone do not
# establish an invocation, parameters, provider, or negotiated protocol.
ALGORITHMS = {
    "AES": ("symmetric", "context_required"),
    "AES/GCM/NoPadding": ("symmetric", "context_required"),
    "AES/CBC/PKCS5Padding": ("symmetric", "context_required"),
    "AES/ECB/PKCS5Padding": ("symmetric", "review_mode"),
    "AES/ECB/NoPadding": ("symmetric", "review_mode"),
    "ChaCha20": ("symmetric", "context_required"),
    "ChaCha20-Poly1305": ("symmetric", "context_required"),
    "DES": ("symmetric", "review_legacy"),
    "DESede": ("symmetric", "review_legacy"),
    "RC4": ("symmetric", "review_legacy"),
    "RSA": ("asymmetric", "context_required"),
    "RSA/ECB/PKCS1Padding": ("asymmetric", "review_context"),
    "RSA/ECB/OAEPWithSHA-256AndMGF1Padding": ("asymmetric", "context_required"),
    "EC": ("asymmetric", "context_required"),
    "ECDH": ("key_agreement", "context_required"),
    "X25519": ("key_agreement", "context_required"),
    "X448": ("key_agreement", "context_required"),
    "Ed25519": ("signature", "context_required"),
    "Ed448": ("signature", "context_required"),
    "SHA256withECDSA": ("signature", "context_required"),
    "SHA256withRSA": ("signature", "context_required"),
    "RSASSA-PSS": ("signature", "context_required"),
    "SHA-256": ("hash", "context_required"),
    "SHA-384": ("hash", "context_required"),
    "SHA-512": ("hash", "context_required"),
    "SHA3-256": ("hash", "context_required"),
    "SHA3-512": ("hash", "context_required"),
    "MD5": ("hash", "review_legacy_context"),
    "SHA-1": ("hash", "review_legacy_context"),
    "HmacSHA256": ("mac", "context_required"),
    "HmacSHA512": ("mac", "context_required"),
    "HKDF": ("kdf", "context_required"),
    "HKDF-SHA256": ("kdf", "context_required"),
    "PBKDF2WithHmacSHA256": ("kdf", "context_required"),
    "Argon2id": ("kdf", "context_required"),
    "scrypt": ("kdf", "context_required"),
    "TLSv1.2": ("protocol", "context_required"),
    "TLSv1.3": ("protocol", "context_required"),
    "ML-KEM": ("pqc_kem", "indicator_only"),
    "ML-KEM-512": ("pqc_kem", "indicator_only"),
    "ML-KEM-768": ("pqc_kem", "indicator_only"),
    "ML-KEM-1024": ("pqc_kem", "indicator_only"),
    "ML-DSA": ("pqc_signature", "indicator_only"),
    "ML-DSA-44": ("pqc_signature", "indicator_only"),
    "ML-DSA-65": ("pqc_signature", "indicator_only"),
    "ML-DSA-87": ("pqc_signature", "indicator_only"),
    "SLH-DSA": ("pqc_signature", "indicator_only"),
    "Kyber": ("pqc_prestandard", "indicator_only"),
    "Dilithium": ("pqc_prestandard", "indicator_only"),
    "SPHINCS+": ("pqc_prestandard", "indicator_only"),
    "X25519MLKEM768": ("pqc_hybrid_identifier", "indicator_only"),
}
PROVIDERS = {"AndroidKeyStore", "Conscrypt", "BouncyCastle", "AndroidOpenSSL"}
API = {
    "Ljavax/crypto/Cipher;": {"getInstance", "init", "doFinal"},
    "Ljavax/crypto/Mac;": {"getInstance", "init", "doFinal"},
    "Ljavax/crypto/KeyAgreement;": {"getInstance", "init", "generateSecret"},
    "Ljavax/crypto/KeyGenerator;": {"getInstance", "generateKey"},
    "Ljavax/crypto/SecretKeyFactory;": {"getInstance", "generateSecret"},
    "Ljava/security/MessageDigest;": {"getInstance", "digest"},
    "Ljava/security/Signature;": {"getInstance", "sign", "verify"},
    "Ljava/security/KeyPairGenerator;": {"getInstance", "generateKeyPair"},
    "Ljava/security/SecureRandom;": {"getInstance", "nextBytes"},
    "Ljava/security/KeyStore;": {"getInstance", "getKey", "setEntry"},
    "Ljavax/net/ssl/SSLContext;": {"getInstance", "init"},
}
LIBRARY_TYPES = {
    "Lorg/bouncycastle/pqc/crypto/mlkem/MLKEMParameters;": ("Bouncy Castle ML-KEM", "pqc_kem"),
    "Lorg/bouncycastle/pqc/crypto/mldsa/MLDSAParameters;": ("Bouncy Castle ML-DSA", "pqc_signature"),
    "Lorg/bouncycastle/pqc/crypto/slhdsa/SLHDSAParameters;": ("Bouncy Castle SLH-DSA", "pqc_signature"),
    "Lorg/bouncycastle/pqc/crypto/crystals/kyber/KyberParameters;": ("Bouncy Castle Kyber", "pqc_prestandard"),
    "Lorg/bouncycastle/pqc/crypto/crystals/dilithium/DilithiumParameters;": ("Bouncy Castle Dilithium", "pqc_prestandard"),
    "Lorg/bouncycastle/crypto/generators/Argon2BytesGenerator;": ("Bouncy Castle Argon2", "kdf"),
    "Lcom/google/crypto/tink/Aead;": ("Google Tink AEAD", "crypto_library"),
    "Lorg/conscrypt/Conscrypt;": ("Conscrypt", "crypto_library"),
}
NATIVE_LIBRARIES = {"libcrypto.so", "libssl.so", "libboringssl.so", "libsodium.so", "liboqs.so", "libwolfssl.so"}


class DexUnsupported(ValueError):
    pass


def dex_identifiers(data: bytes) -> list[dict]:
    """Read standard little-endian DEX identifier tables, not instructions.

    A method ID is a table reference, not a proven call site. String IDs are
    not linked to method IDs. This is deliberately not a full DEX validator.
    """
    if len(data) < 112 or len(data) > MAX_DEX or data[:8] not in {
        b"dex\n035\0", b"dex\n037\0", b"dex\n038\0", b"dex\n039\0", b"dex\n040\0"
    }:
        raise DexUnsupported("unsupported_dex_header")
    def u32(pos):
        return struct.unpack_from("<I", data, pos)[0]
    if u32(32) != len(data) or u32(36) != 112 or u32(40) != 0x12345678:
        raise DexUnsupported("unsupported_dex_layout")
    data_size, data_off = u32(104), u32(108)
    if data_off < 112 or data_off + data_size != len(data):
        raise DexUnsupported("invalid_dex_data_range")
    def table(pos, width, limit):
        count, offset = u32(pos), u32(pos + 4)
        if count > limit or (count == 0 and offset != 0) or (count and (
                offset < 112 or offset % 4 or offset + count * width > data_off)):
            raise DexUnsupported("invalid_or_oversized_dex_table")
        return count, offset
    ns, so = table(56, 4, MAX_STRINGS)
    nt, to = table(64, 4, 65535)
    np, po = table(72, 12, 65535)
    nm, mo = table(88, 8, 65535)
    ranges = sorted((off, off + count * width) for count, off, width in
                    ((ns, so, 4), (nt, to, 4), (np, po, 12), (nm, mo, 8)) if count)
    if any(a[1] > b[0] for a, b in zip(ranges, ranges[1:])):
        raise DexUnsupported("overlapping_dex_tables")
    # Match short ASCII identifiers only; arbitrary MUTF-8 is never decoded.
    known = set(ALGORITHMS) | PROVIDERS | set(API) | set(LIBRARY_TYPES)
    known.update(name for names in API.values() for name in names)
    lookup = {s.encode("ascii"): s for s in known}
    matches = {}
    for i in range(ns):
        off = u32(so + i * 4)
        if not data_off <= off < len(data):
            raise DexUnsupported("invalid_dex_string_offset")
        # Short ASCII matches have a single-byte UTF-16 length prefix.
        length = data[off]
        if 0 < length < MAX_IDENTIFIER and off + 1 + length < len(data):
            if data[off + 1 + length] == 0:
                name = lookup.get(data[off + 1:off + 1 + length])
                if name is not None:
                    matches[i] = name
    findings = {}
    def add(finding):
        findings.setdefault((finding["kind"], finding["identifier"]), finding)
    for i, name in matches.items():
        if name in ALGORITHMS:
            family, review = ALGORITHMS[name]
            add({"kind": "algorithm_string_id", "identifier": name, "family": family,
                             "review": review, "table_index": i})
        elif name in PROVIDERS:
            add({"kind": "provider_string_id", "identifier": name, "family": "provider",
                             "review": "indicator_only", "table_index": i})
    types = {}
    for i in range(nt):
        ref = u32(to + i * 4)
        if ref >= ns:
            raise DexUnsupported("invalid_dex_type_index")
        name = matches.get(ref)
        if name in API or name in LIBRARY_TYPES:
            types[i] = name
        if name in LIBRARY_TYPES:
            label, family = LIBRARY_TYPES[name]
            add({"kind": "library_type_id", "identifier": label, "descriptor": name,
                             "family": family, "review": "indicator_only", "table_index": i})
    for i in range(nm):
        owner, proto, ref = struct.unpack_from("<HHI", data, mo + i * 8)
        if owner >= nt or proto >= np or ref >= ns:
            raise DexUnsupported("invalid_dex_method_index")
        cls, name = types.get(owner), matches.get(ref)
        if cls in API and name in API[cls]:
            add({"kind": "crypto_method_id", "identifier": cls + "->" + name,
                             "family": "crypto_api", "review": "reference_only", "table_index": i})
    # Deduplicate identical allowlisted identifiers per evidence kind and DEX;
    # first table index is retained for reproducibility, not multiplicity.
    return sorted(findings.values(), key=lambda x: (x["kind"], x["identifier"]))


def inventory_crypto(path: Path) -> dict:
    files, findings, native = [], [], []
    total = 0
    with zipfile.ZipFile(path) as apk:
        dex = sorted((i for i in apk.infolist() if DEX_NAME.fullmatch(i.filename)), key=lambda i: i.filename)
        omitted = max(0, len(dex) - MAX_DEX_FILES)
        for item in dex[:MAX_DEX_FILES]:
            if item.file_size > MAX_DEX or total + item.file_size > MAX_TOTAL_DEX:
                files.append({"entry": item.filename, "status": "not_scanned", "reason": "resource_limit"})
                continue
            total += item.file_size
            try:
                with apk.open(item) as stream:
                    data = stream.read(MAX_DEX + 1)
                if len(data) != item.file_size:
                    raise DexUnsupported("invalid_dex_size")
                got = dex_identifiers(data)
            except DexUnsupported as exc:
                files.append({"entry": item.filename, "status": "not_scanned", "reason": str(exc)})
                continue
            except (zipfile.BadZipFile, RuntimeError, OSError):
                files.append({"entry": item.filename, "status": "not_scanned", "reason": "unreadable_dex"})
                continue
            files.append({"entry": item.filename, "status": "identifier_tables_scanned"})
            findings.extend(dict(f, entry=item.filename) for f in got)
        for item in apk.infolist():
            parts = item.filename.split("/")
            if len(parts) == 3 and parts[0] == "lib" and parts[2] in NATIVE_LIBRARIES:
                # Only allowlisted name, never arbitrary archive metadata.
                native.append(parts[2])
    coverage = "no_dex_entries" if not files else (
        "limited_identifier_inventory" if not omitted and all(f["status"] == "identifier_tables_scanned" for f in files)
        else "partial_or_unavailable")
    return {"catalog_version": CATALOG_VERSION, "coverage": coverage, "dex_files": files,
            "dex_files_omitted_by_count_limit": omitted,
            "findings": findings, "native_library_name_indicators": sorted(set(native)),
            "pqc_status": "static_indicators_found" if any(f["family"].startswith("pqc_") for f in findings)
                          else "not_established", "runtime_use": "not_assessed",
            "not_assessed": ["call_sites", "algorithm_to_api_binding", "key_sizes", "nonce_generation",
                             "native_code", "dynamic_code", "protocol_negotiation", "server_crypto",
                             "pqc_correctness", "implementation_security"]}
