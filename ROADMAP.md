# Roadmap

The objective is practical interoperability checking, not the implementation
of cryptographic primitives or claims of security certification.

## v0.2.0 — reproducible reference runners

- Strict parser behavior, broader synthetic fixtures, Java and macOS Swift adapters.
- Structured report comparison and a reusable composite Action.
- Release only after all documented CI checks pass.

## Next — independent application integrations

- Validate real Android runtime/providers and iOS simulator/device CryptoKit.
- Obtain reproducible feedback from application developers; publish only with
  permission and without any production keys, user data, or private protocols.
- Explore licensed public corpus import (e.g. Wycheproof); keep test vector
  provenance, algorithm constraints and license attribution explicit.
- Improve packaging and installation based on actual user needs.
- Consider ChaCha20-Poly1305 and further algorithms only with clear fixture
  format, trusted references and independent checks.

Success means reproducible integrations, actual feedback and ongoing
maintenance, not artificial stars, downloads or inflated case counts.
