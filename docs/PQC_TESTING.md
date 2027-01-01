# Post-quantum interoperability

This desktop testing utility uses existing runtime cryptography APIs, not its own implementation. The standards are [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). The upstream test source is [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files). See the [source notice](../fixtures/pqc/NIST-NOTICE.md) and [manifest](../fixtures/pqc/manifest.json).

## Reproduce

Use Node.js 24.8 or newer within the 24 series, Python 3.12 and the repository's pinned `requirements.txt` dependency. From the repository root:

```sh
python -m pip install -r requirements.txt
python tools/check_pqc_sources.py
node tools/pqc_vectors.mjs
python tools/pqc_interop.py
python -m unittest discover -s tests -p test_pqc_corpus.py -v
```

With a local checkout of the pinned upstream revision, independently verify the full Git blob identity of each prompt/answer file and rejoin the selected cases:

```sh
python tools/check_pqc_sources.py --upstream /path/to/ACVP-Server/gen-val/json-files
```

The default check validates the selected fixture SHA-256 and metadata without network access; it does not download or recompute the full upstream blobs. No test keys or shared secrets from generated checks are written to reports.

## Coverage and boundaries

| Test | Cases | Parameter sets |
| --- | ---: | --- |
| NIST decapsulation | 6 | ML-KEM-512, 768, 1024 |
| NIST pure signature verification | 4 | ML-DSA-44, SLH-DSA-SHA2-128f (one valid and one invalid each) |
| Generated Node.js checks | 7 | Three ML-KEM, three ML-DSA, one SLH-DSA |
| Bidirectional Python/Node | 5 | ML-KEM-768/1024, ML-DSA-44/65/87 |

ML-KEM implicit rejection returns an alternative secret for a modified ciphertext; it must not be reported as a conventional validation error. The ACVP files are a selected subset, not the full validation corpus. Python and Node may share OpenSSL lineage; provider versions are recorded and independent implementation coverage is not established. Hybrid protocol testing is pending (the locally checked Node 24 API does not accept the X25519MLKEM768 key type); no ad hoc algorithm combination is substituted. SLH-DSA cross-runtime testing, broader parameter and mode coverage, independent implementations and mobile PQC are not implemented. Neither these tests nor Android static identifier evidence establish actual application security or certification.
