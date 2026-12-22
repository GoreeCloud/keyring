# GoreeCloud Keyring

Hardware-rooted trust. Protected secrets. Complete control.

**Experimental synthetic foundation only. No production security operations.**
Keyring is planned as a native open-source system keyring and provider-backed
cryptographic trust platform. So far it holds a metadata eligibility model, a
command that prints fixed text, and a counter for Vault that has been tried only
in memory and in a simulated TPM. The `gc-keyring` program does not accept
secret material, read files, call TPMs, perform cryptography, open network
listeners, authenticate peers or authorize actual operations. Do not use it to
protect real resources. All eligibility inputs, including presence and time,
are synthetic. No release has been qualified.

Run `cargo test --locked --offline` and `cargo run --locked --offline -- status`.
See [security boundary](docs/BOUNDARY.md) and the in-memory
[generation counter model](docs/GENERATION-COUNTER.md) for Vault. Apache-2.0 first-party code.

Project records: [implemented](docs/IMPLEMENTED%20FEATURES.md),
[planned](docs/PLANNED%20FEATURES.md), [roadmap](docs/ROADMAP.md),
[integrations](docs/INTEGRATIONS.md),
[objectives](docs/COMPETITIVE-OBJECTIVES.md) and
[changes](docs/CHANGELOGS.md).
