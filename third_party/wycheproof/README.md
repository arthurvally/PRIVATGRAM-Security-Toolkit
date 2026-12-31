# Vendored upstream reference vectors

Source: [C2SP Wycheproof](https://github.com/C2SP/wycheproof/tree/cb2308fa39a7451e03405ef4796d62dc9924d82d), revision `cb2308fa39a7451e03405ef4796d62dc9924d82d`.

The two gzip files preserve the upstream JSON bytes losslessly; the original
filenames, byte lengths, Git blob IDs and SHA-256 hashes are recorded in
[`fixtures/reference/manifest.json`](../../fixtures/reference/manifest.json).
The upstream [Apache License, Version 2.0](LICENSE) is included unmodified.
Retain the upstream notices and this attribution when redistributing the data.

The adapted fixtures under `fixtures/reference/` are derived from these
files. Changes made by this toolkit: select strict compatible parameters,
map valid AES-GCM to roundtrip and invalid AES-GCM to authenticated rejection,
map valid HKDF to derivation, rename fields, preserve the upstream tcId in
each ID, exclude duplicates and unsupported cases, and reserialize to the
toolkit schema. These are not newly computed expected cryptographic values.
The manifest records the excluded tcIds and reasons.

This is a subset of Wycheproof, not the complete corpus or a claim of
certification, endorsement or cryptographic security. Original toolkit code
is MIT; upstream data and its adaptations are Apache-2.0.
