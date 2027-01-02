"""Cross-runtime checks, not a guarantee of independent crypto implementations."""
import json
from pathlib import Path
import subprocess
import sys

from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

BRIDGE = Path(__file__).with_name("pqc_bridge.mjs")


def bridge(key, *, node="node", **request):
    request["key"] = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()).hex()
    # The ephemeral test key and results stay in the process pipe, not logs or disk.
    run = subprocess.run([str(node), str(BRIDGE)], input=json.dumps(request), capture_output=True,
                         text=True, timeout=30, check=False)
    if run.returncode:
        raise RuntimeError("PQC bridge execution failed; no test material logged")
    return json.loads(run.stdout)


def main(node="node"):
    rows = []
    for cls in (mlkem.MLKEM768PrivateKey, mlkem.MLKEM1024PrivateKey):
        key = cls.generate()
        secret, ciphertext = key.public_key().encapsulate()
        result = bridge(key, node=node, operation="kem", ciphertext=ciphertext.hex())
        ok = (bytes.fromhex(result["decapsulated"]) == secret and
              key.decapsulate(bytes.fromhex(result["ciphertext"])) == bytes.fromhex(result["secret"]))
        rows.append({"algorithm": cls.__name__, "operation": "bidirectional_encap_decap", "pass": ok})
    for cls in (mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey):
        key = cls.generate()
        message, context = b"PST public synthetic message", b"PST interop"
        result = bridge(key, node=node, operation="signature", message=message.hex(), context=context.hex(),
                        signature=key.sign(message, context).hex())
        key.public_key().verify(bytes.fromhex(result["signature"]), message, context)
        rows.append({"algorithm": cls.__name__, "operation": "bidirectional_sign_verify",
                     "pass": result["verified"] is True and result["rejected"] is True})
    report = {"schema": "pst-pqc-interop-v1", "python": sys.version.split()[0],
              "python_provider": backend.openssl_version_text(),
              "node": subprocess.check_output([str(node), "-p", "process.version"], text=True).strip(),
              "node_provider": subprocess.check_output([str(node), "-p", "process.versions.openssl"], text=True).strip(),
              "implementation_independence": "not_established", "results": rows}
    print(json.dumps(report, indent=2))
    return 0 if all(row["pass"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
