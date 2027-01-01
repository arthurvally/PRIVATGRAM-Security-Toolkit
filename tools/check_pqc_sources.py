"""Verify corpus hashes; optionally reproduce selected cases from pinned ACVP files."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "fixtures" / "pqc"


def git_blob_sha1(raw):
    return hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()


def checked(root=ROOT, upstream=None):
    manifest = json.loads((root / "manifest.json").read_bytes())
    if manifest["schema"] != "pst-pqc-source-manifest-v1":
        raise ValueError("unexpected manifest schema")
    names, identifiers = set(), set()
    for entry in manifest["files"]:
        name = entry["name"]
        if Path(name).name != name or name in names:
            raise ValueError("duplicate or invalid fixture name")
        names.add(name)
        raw = (root / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            raise ValueError("fixture digest mismatch")
        d = json.loads(raw)
        if (d["schema"] != "pst-pqc-acvp-v1" or d["revision"] != manifest["revision"]
                or d["source"] != entry["source"] or d["tgId"] != entry["tgId"]
                or [c["tcId"] for c in d["cases"]] != entry["tcIds"]):
            raise ValueError("fixture metadata mismatch")
        for c in d["cases"]:
            identity = (d["source"], d["tgId"], c["tcId"])
            if identity in identifiers:
                raise ValueError("duplicate case")
            identifiers.add(identity)
        if upstream is not None:
            source = d["source"]
            originals = []
            for kind in ("prompt", "expectedResults"):
                raw_source = (upstream / source / (kind + ".json")).read_bytes()
                if git_blob_sha1(raw_source) != manifest["sourceGitBlobSha1"][source][kind]:
                    raise ValueError("wrong pinned upstream blob")
                originals.append(json.loads(raw_source))
            prompt, answer = (next(g for g in doc["testGroups"] if g["tgId"] == d["tgId"]) for doc in originals)
            if prompt["parameterSet"] != d["parameterSet"]:
                raise ValueError("parameter set mismatch")
            if d["operation"] == "decapsulate" and prompt.get("function") != "decapsulation":
                raise ValueError("unexpected KEM operation")
            if d["operation"] == "verify" and (prompt.get("signatureInterface"), prompt.get("preHash")) != ("external", "pure"):
                raise ValueError("unexpected signature mode")
            for c in d["cases"]:
                p = next(t for t in prompt["tests"] if t["tcId"] == c["tcId"])
                a = next(t for t in answer["tests"] if t["tcId"] == c["tcId"])
                if c != (p | a):
                    raise ValueError("case differs from upstream")
    if names != {p.name for p in root.glob("*.json")} - {"manifest.json"} or not identifiers:
        raise ValueError("unlisted or empty corpus")
    return len(identifiers)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, help="local pinned ACVP gen-val/json-files directory")
    args = parser.parse_args()
    n = checked(upstream=args.upstream)
    print(f"PQC corpus: {n} cases, hashes and metadata verified" +
          ("; upstream cases reproduced" if args.upstream else "; full upstream files not supplied"))
