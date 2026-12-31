# Fixture format v1

UTF-8 JSON object with exactly two fields: `schema` (literal
`pst-fixtures-v1`) and `cases` (array of 1–1000 unique cases).
The file cannot exceed 1 MiB. JSON object member names must be unique after
JSON escape decoding (including at the document root and inside cases). Each ID is a unique string of 1–80 lowercase
ASCII letters/digits, underscores or hyphens, starting with a letter or digit.
Hex fields represent raw bytes: even length, upper or lower case accepted,
no prefix or whitespace; an empty string denotes zero bytes.

| Field | AES-GCM roundtrip | AES-GCM reject | HKDF |
|---|---|---|---|
| id | required | required | required |
| algorithm | aes-256-gcm | aes-256-gcm | hkdf-sha256 |
| operation | roundtrip | reject | derive |
| key | 32 bytes | 32 bytes | absent |
| nonce | 12 bytes | 12 bytes | absent |
| aad | hex | hex | absent |
| plaintext | hex | absent | absent |
| ciphertext | hex | hex | absent |
| tag | 16 bytes | 16 bytes | absent |
| ikm | absent | absent | hex |
| salt | absent | absent | hex |
| info | absent | absent | hex, max 1024 bytes |
| length | absent | absent | integer 1–8160 |
| okm | absent | absent | hex, exactly length bytes |

A roundtrip passes only when both the generated ciphertext and tag match the
fixture and decrypting it matches plaintext. A reject case passes only when
authenticated decryption rejects the input; malformed keys/nonce/tag lengths
are invalid fixtures, not successful rejections. An HKDF case passes only
when derived key bytes match exactly. An implementation must not output
decrypted plaintext unless authentication succeeded; this suite only emits
status results.

JSON report shape:

```json
{
  "schema": "pst-report-v1",
  "total": 1,
  "passed": 1,
  "failed": 0,
  "results": [{"id": "example", "pass": true}]
}
```

Compare reports by case ID and status. Each fixture is test material only.
The spec doesn't describe a network envelope, a complete encryption protocol,
safe nonce generation or key management for production.


## Comparing runtimes

`compare.py` validates each runner's `pst-report-v1` report against the fixture
IDs in order, checks aggregate counts and the exit status, and reports
disagreements by case ID. `--output path.json` writes a `pst-comparison-v1`
object with keys `schema`, `pass` (boolean), `differences` (array of objects
with `id` and runner boolean `results`), and `runners` (name to full report).
Agreement on a failed case is still a failed comparison. The Java and Swift
adapters receive a bounded, validated hex-and-tab line protocol from the Python
gateway and emit ID/status frames; these are internal, not public fixture formats.

Report output must not resolve to the input fixture, including via a symbolic or hard link. Output is written to a temporary file in the destination directory and atomically replaces the report after a successful write. A collision is a usage error (exit 2); the input is unchanged.
