#!/usr/bin/env python3
"""Build reproducible synthetic edge cases; never use these values in production."""
import argparse
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

OUT = Path(__file__).resolve().parents[1] / "fixtures/edge-cases.json"


def sample(label, n):
    return hashlib.shake_256(("pst-public-fixtures-v0.2:" + label).encode("ascii")).digest(n)


def flip(data):
    return bytes([data[0] ^ 1]) + data[1:] if data else b"\x01"


def generate():
    cases = []
    for size in (0, 1, 15, 16, 17, 31, 32, 257):
        for aad_size in (0, 1, 33):
            id_ = f"aes-p{size}-aad{aad_size}"
            key, nonce = sample(id_ + "-key", 32), sample(id_ + "-nonce", 12)
            aad, plain = sample(id_ + "-aad", aad_size), sample(id_ + "-plain", size)
            sealed = AESGCM(key).encrypt(nonce, plain, aad)
            case = dict(id=id_, algorithm="aes-256-gcm", operation="roundtrip",
                        key=key.hex(), nonce=nonce.hex(), aad=aad.hex(),
                        ciphertext=sealed[:-16].hex(), tag=sealed[-16:].hex(),
                        plaintext=plain.hex())
            cases.append(case)
            # Each mutation changes exactly one authenticated input. Empty input
            # becomes a one-byte input, testing insertion as well as bit flips.
            for field in ("tag", "ciphertext", "aad", "nonce"):
                bad = {k: v for k, v in case.items() if k != "plaintext"}
                bad.update(id=f"{id_}-reject-{field}", operation="reject")
                bad[field] = flip(bytes.fromhex(case[field])).hex()
                cases.append(bad)
    # Exercise extract/expand boundaries, including HMAC key size and HKDF maximum.
    for ikm_n, salt_n, info_n, length in (
        (0, 0, 0, 1), (1, 0, 0, 32), (32, 1, 1, 31),
        (32, 32, 0, 32), (32, 63, 32, 33), (32, 64, 33, 63),
        (32, 65, 64, 64), (64, 80, 65, 65), (32, 32, 1024, 96),
        (128, 0, 33, 128), (31, 127, 0, 255), (32, 32, 8, 8160),
    ):
        id_ = f"hkdf-i{ikm_n}-s{salt_n}-f{info_n}-n{length}"
        ikm, salt, info = (sample(id_ + label, n) for label, n in
                           (("-ikm", ikm_n), ("-salt", salt_n), ("-info", info_n)))
        okm = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)
        cases.append(dict(id=id_, algorithm="hkdf-sha256", operation="derive",
                          ikm=ikm.hex(), salt=salt.hex(), info=info.hex(),
                          length=length, okm=okm.hex()))
    return json.dumps({"schema": "pst-fixtures-v1", "cases": cases}, indent=2) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if regenerated output differs")
    args = parser.parse_args()
    text = generate()
    if args.check:
        if OUT.read_bytes() != text.encode():
            parser.exit(1, "edge fixture regeneration mismatch\n")
        print("Generated fixtures are reproducible.")
    else:
        OUT.write_bytes(text.encode())
        print(f"Wrote {OUT.name}")


if __name__ == "__main__":
    main()
