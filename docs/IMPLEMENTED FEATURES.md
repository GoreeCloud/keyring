# Implemented features

| Document control | Value |
| --- | --- |
| Internal document revision | rev.8 |
| Last edited | 2026-12-23T07:46:55+00:00 |
| External document version | Not assigned |

Nothing here protects real secrets. "Implemented" means that the code is on `main` and its tests pass on GitHub's Linux runners.

| Capability | Where | State |
| --- | --- | --- |
| Rules that decide whether a key operation would be allowed | `src/lib.rs` | Model on synthetic input. It authorizes nothing. |
| `gc-keyring status` and `demo` | `src/main.rs` | Prints fixed text. Accepts no secrets, files, hardware or network. |
| One-use reservation of a grant | `src/reservation.rs` | Linux only, synthetic grants. |
| Encrypted records, signed recovery and signer changes | `src/envelope_fixture.rs` | Compiled for tests only. |
| Approval tickets and issuer status shared with Vault | `src/trust_fixture.rs`, [contract](TRUST-OPERATION-TICKET.md) | Compiled for tests only. |
| Generation counter for Vault | `src/generation.rs`, [rules](GENERATION-COUNTER.md) | In memory only. |
| Counter kept by a TPM | [`qualification/tpm-counter`](../qualification/tpm-counter/README.md) | Simulated TPM, or one that its owner has named. Ran once on a real TPM, with made-up data, across a restart. |
| Counter service for several users | [`qualification/counter-service`](../qualification/counter-service/README.md) | Test only: in memory. Tells users apart, not programs. |
| Counter service with a TPM | [`qualification/tpm-service`](../qualification/tpm-service/README.md) | Test only: simulated TPM. Survives sudden stops, lost messages and restored files. |
| Installer for that service | [`qualification/tpm-service/install`](../qualification/tpm-service/install/README.md) | Test only: tried on throwaway machines. Refuses a real TPM, unless its owner has named exactly that one. |
| Recovery from a lost counter | [`RECOVERY.md`](../qualification/tpm-service/install/RECOVERY.md) | Tried in simulation: cleared TPM, old files, lost disk, new computer, reached limit |

## Platforms

| Platform | State |
| --- | --- |
| Linux x86_64 | Built and tested |
| Everything else | Not tested |

## Known limits

- No installed daemon, credential store, Secret Service, API, app or installer exists.
- Callers are checked only in the test service, by user. The service has not used a real TPM.
- A power cut has been simulated, never tested on real hardware.
- The work has been reviewed by its author only.

See [the security boundary](BOUNDARY.md) for details.
