# Trusted generation counter

Status: rules and in-memory model (`src/generation.rs`), plus a simulated TPM qualification. There is no durable or rollback-resistant counter for real use yet, and callers are only checked in a test service. Do not rely on it to protect real data.

## Why it exists

A Vault chamber file is encrypted and authenticated, but an older copy of it is just as authentic. Something outside the file must remember which save is current. Vault owns the file; Keyring owns this counter. The file format and the full contract are in the Vault repository, `docs/CHAMBER-FORMAT.md`.

## Rules

A mark is a generation number and a random save label. For each store the counter keeps one mark: the current save.

| Call | Allowed when | Result |
| --- | --- | --- |
| `register(first)` | The store is unknown and the generation is 1 | `first` is current |
| `advance(current, next)` | `current` matches and `next` is exactly one higher | `next` is current |

Vault stores the new save beside the current one and then calls `advance`. That one change decides which save counts, so nothing is ever pending.

Every other call is refused and changes nothing. A counter that wears out also refuses both calls once it reaches its write limit, with an answer of its own, and `read` keeps working. The case file does not cover the limit. `tests/fixtures/counter-contract-v2.txt` lists the shared cases. Vault runs the same file; change both together, under a new version.

## Simulated TPM

[A separate qualification crate](../qualification/tpm-counter/README.md) keeps these rules in a simulated TPM. It resists restored files. Each Vault save makes one TPM write, and the industry minimum for a TPM's lifetime is small, so the counter tracks its writes, warns early and stops at a limit. It ran [once on a real TPM](../qualification/tpm-counter/README.md#once-on-a-real-tpm), with made-up data.

## Service

[A small local service](../qualification/counter-service/README.md) answers several users of one machine and keeps their stores apart. The kernel tells it which user is asking. It cannot tell apart two programs of the same user. [Joined with the simulated TPM](../qualification/tpm-service/README.md), it keeps every confirmed change when it is killed or the TPM loses power. [An installer](../qualification/tpm-service/install/README.md) is tested on throwaway machines. It refuses a real TPM unless the owner has named exactly that one. [Recovery from a lost counter](../qualification/tpm-service/install/RECOVERY.md) has been tried there as well. All of this is for tests only.

## Machines without a TPM

A hosted server never opens a chamber. It only stores the sealed files, and needs no counter. Its operator can copy the server or set it back to an earlier state, so nothing kept there could serve as a trusted counter. A device that opens chambers uses its own counter, which also notices when the server hands back an older file.

Still open: devices that open chambers but have no TPM, such as phones, and one chamber shared by several devices, because each counter only knows the saves made through it.

## Decisions for the first real TPM

The owner accepted these on December 23, 2026. They do not approve putting the service on a computer.

| Question | Decision | Reason |
| --- | --- | --- |
| Who holds the TPM owner's authority? | Leave it as it is, which on Linux usually means that root can use it | Only root and the TPM's group can reach the device, and root can already read the counter's secret. A password there would add little, and other software that uses the TPM would need it too. This holds only while no ordinary account is in that group, so the installer refuses otherwise. |
| Which write limit? | Warn at 2,500 writes and stop at 3,125, unless the maker gives a figure | It is the least that the industry profile requires. A person can raise it later. |
| What about writes made before? | Unknown, so count only our own | A TPM does not report its wear. |
| What if the counter is lost? | Restore each chamber from a copy, by a person's decision | It has been tried in simulation. |

## Before a real counter

| Requirement | Evidence needed |
| --- | --- |
| Rollback resistance | State kept where replacing or restoring files, disk images or virtual machine snapshots cannot lower it. A plain file does not qualify. |
| Durability | Each change survives power loss before the reply. An unclear outcome is reported as unavailable, never as success. |
| Order | A request never takes effect after a later one was answered. Vault deletes the save that is not current, so a late change would name a save that is gone. |
| Caller identity | Only the authorized Vault for a store can call. Other callers get the same answer as for an unknown store. |
| Hardware limits | A Vault save makes one change. TPM counters and storage have limited write endurance, so measure the expected use first. |
| Loss and replacement | A documented, deliberate recovery path for a failed device. Never reset a counter silently. |
