# Security

This repository provides synthetic interoperation tests, not a production
cryptographic library or a comprehensive security audit. A passing suite only
indicates the listed test cases behave as expected on the tested runtimes.

Never post secrets or exploitable production details in issues or pull
requests. Once published, use GitHub private vulnerability reporting if the
maintainer enables it; otherwise contact the maintainer through the public
GitHub profile and ask for a private reporting channel without including
sensitive details. Only test code and systems that you own or are authorized
to test.

## Scope

Report fixture parsing errors, incorrect expected-output verification and
authentication failures incorrectly treated as success. Do not send customer
records, bank infrastructure information or live cryptographic material.
