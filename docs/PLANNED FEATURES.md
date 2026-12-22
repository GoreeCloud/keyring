# Planned features

| Document control | Value |
| --- | --- |
| Internal document revision | rev.3 |
| Last edited | 2026-12-22T19:06:33+00:00 |
| External document version | Not assigned |

None of this exists yet. Order and gates are in [the roadmap](ROADMAP.md).

| Priority | Capability | Depends on | Accepted when |
| --- | --- | --- | --- |
| 1 | A real counter for Vault on machines with a TPM | A chosen write limit for the TPM model, an owner for its secret, a recovery path, the owner's approval for that machine | Power loss, restored files and a lost TPM are tested on that hardware |
| 1 | A counter for personal devices without a TPM, such as phones | A design decision; hosted servers need none, because they [never open chambers](GENERATION-COUNTER.md#machines-without-a-tpm) | Restoring the device cannot bring back an older state unnoticed |
| 1 | One chamber used on several devices | A design decision | A save on one device is accepted on the others, and an older one is still refused |
| 1 | Counter service with a TPM behind it | The two qualification crates, joined | The user tests pass with a simulated TPM, across restarts and power cuts |
| 1 | Installing the service | Its own system user, a service file with a sandbox, and the owner's approval for the machine | It starts, stops, updates and is removed cleanly, and no other user can reach its files |
| 2 | Telling programs of one user apart | Sandboxed apps, or a separate user for each program | A program without a grant is refused although it runs as the same user |
| 2 | Encrypted local credential store with separate collections | Key custody and unlock | Damage, crash, wrong-user and restore tests pass |
| 2 | Secret Service on Linux | Local daemon | Common Linux apps can store and read, and cannot read each other's items without a grant |
| 2 | Command line and headless use | Local daemon | Secrets are never accepted as arguments, and access is limited by scope and time |
| 3 | TPM keys, PKCS#11 and device attestation | Provider interface | Tests pass on a real and a simulated TPM, and replayed evidence is refused |
| 3 | Key rotation, revocation and certificates | Credential store | A revoked key stops working everywhere it was granted |
| 4 | Self-hosted management service and web interface | Identity | Each installation is isolated and uses its own accounts and keys |
| 4 | Linux and Android apps, then Windows and Apple | Stable local interface | Accessibility and platform tests pass |

## Ideas that would set Keyring apart

- **Keyless Access:** apps use a key without ever holding it.
- **Permission Lens:** shows who was given access, why, and how to take it back.
- **Trust Continuity:** checks before a firmware or system update whether it would lock keys away.
- **Recovery Guardian:** warns about missing recovery, unused credentials and expiring certificates.
- **Trust Passport:** proves which device is asking, and that the proof is fresh.
- **Compromise Containment:** suspends access during an incident without blocking the owner's recovery.
