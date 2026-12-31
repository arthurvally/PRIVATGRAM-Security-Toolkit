# PRIVATGRAM Security Toolkit

An independent, lightweight cryptographic interoperability fixture runner for
developers building secure messaging and cross-platform applications.

## Why this exists

Different runtimes can serialize keys, nonces, associated data and authentication
tags differently. A small, portable fixture suite helps catch those differences
before integrating application protocols. The same synthetic JSON fixtures are
checked independently with Python's cryptography package and Node's native
cryptography API. Both produce identical machine-readable reports.

This project is an early-stage developer utility, not a messaging application,
encryption product, implementation of any proprietary protocol, security audit,
or assurance of production security. The initial suite validates only the
specified primitive operations.

## Features

- AES-256-GCM positive fixtures: empty plaintext, binary payloads, UTF-8 text,
  associated data and separate 16-byte authentication tags.
- Negative authentication fixtures: modified tag, ciphertext, nonce, AAD and key.
- HKDF-SHA-256 expected-output checks, including an RFC 5869 test vector.
- Strict field, byte-length and fixture-schema validation.
- Identical JSON status reports and nonzero exit codes on failures.
- Command-line regression tests and a CI matrix for Python and Node.

## Quick start

Requires Python 3.11+ and Node.js 22+; Node has no external dependencies.
Install Python's runtime dependency in a virtual environment.

```sh
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python verify.py fixtures/v1.json
node verify.mjs fixtures/v1.json
python -m unittest discover -s tests -v
```

Each baseline verifier should print **12/12 cases passed**.

For CI integrations:

```sh
python verify.py fixtures/v1.json --json
node verify.mjs fixtures/v1.json --json
```

Exit codes: **0** all cases passed, **1** at least one computed mismatch or
unexpected authentication success, **2** invalid fixture or usage error.

## Use your own synthetic fixtures

See [FIXTURE_FORMAT.md](FIXTURE_FORMAT.md). Write expected outputs from an
independent known-good implementation, then compare results across runtimes.
A future Android/iOS adapter can emit or consume the same format; native
mobile adapters are not included in this initial release.

**Never supply production keys, real user messages, customer data or live
service details.** All included keys are deterministic, deliberately public
test values, not suitable for any live encryption. Do not reuse these
keys or nonces outside isolated tests.

## References

- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869), Appendix A.1.
- [NIST SP 800-38D: GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final).

## Validation status

The initial fixture suite passed 12/12 cases in both Python 3.12.16
(cryptography 50.0.0) and Node.js 24.24.0, and all 18 dual-runner regression
tests passed locally. These checks are limited to synthetic fixtures and are
not evidence of protocol security, external adoption, or production readiness.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
The first release focuses on a reproducible minimum. No claim is made about
external adoption or production deployment. Feedback from independent
developers and actual integrations are welcome.

## Roadmap

1. Add Swift CryptoKit and Android/JCA fixture runners and compare outputs.
2. Add generated edge-case fixtures and deterministic report diffing.
3. Collect reproducible integration examples and community feedback.
4. Document interoperability limitations and maintain release notes.

## License

This toolkit is released under the [MIT License](LICENSE). The license applies
only to the files in this repository, not to any separately maintained software.
