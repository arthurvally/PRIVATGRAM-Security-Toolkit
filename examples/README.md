# Integrate into your own project

1. Create a **synthetic** JSON file based on [custom-fixture.json](custom-fixture.json).
   It contains one AES-GCM roundtrip and one changed-tag rejection.
2. Run `python compare.py examples/custom-fixture.json --runners python node java`
   from this repository to see the format of an interoperability check.
3. Copy [ci-workflow.yml](ci-workflow.yml) to your project's
   `.github/workflows/crypto-fixtures.yml` and change the fixture path.
   This example requires the published v0.2.0 tag, a Linux runner and network
   access for the Python dependency. The Action sets up Python and Node, then
   outputs a JSON report; no production data should ever be provided.
4. Use [FIXTURE_FORMAT.md](../FIXTURE_FORMAT.md) to generate expected outputs
   from your own independent reference. These checks are not a security audit.

The native adapters are reference runners for the JDK and experimental
macOS CryptoKit (separate CI verification pending).
A real Android or iOS application can compare its own synthetic outputs using
the same JSON format; this does not mean those device environments are tested.
