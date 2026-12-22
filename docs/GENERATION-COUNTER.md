# Trusted generation counter

Status: rules and in-memory model (`src/generation.rs`), plus a simulated TPM qualification. There is no durable or rollback-resistant counter for real use yet, and no caller is authenticated. Do not rely on it to protect real data.

## Why it exists

A Vault chamber file is encrypted and authenticated, but an older copy of it is just as authentic. Something outside the file must remember which save is current. Vault owns the file; Keyring owns this counter. The file format and the full contract are in the Vault repository, `docs/CHAMBER-FORMAT.md`.

## Rules

A mark is a generation number and a random save label. For each store the counter keeps the current mark and at most one pending mark.

| Call | Allowed when | Result |
| --- | --- | --- |
| `register(first)` | The store is unknown and the generation is 1 | `first` is current |
| `prepare(current, next)` | `current` matches, nothing is pending, `next` is exactly one higher | `next` is pending |
| `settle(landed)` | `landed` is the current or the pending mark | `landed` is current, nothing is pending |

Every other call is refused and changes nothing. `tests/fixtures/counter-contract-v1.txt` lists the shared cases. Vault runs the same file; change both together, under a new version.

## Simulated TPM

[A separate qualification crate](../qualification/tpm-counter/README.md) keeps these rules in a simulated TPM. It resists restored files, but each Vault save costs two TPM writes, and the industry minimum for a TPM's lifetime is small. It recommends a contract that needs one write per save. Nothing here has touched a real TPM.

## Before a real counter

| Requirement | Evidence needed |
| --- | --- |
| Rollback resistance | State kept where replacing or restoring files, disk images or virtual machine snapshots cannot lower it. A plain file does not qualify. |
| Durability | Each change survives power loss before the reply. An unclear outcome is reported as unavailable, never as success. |
| Caller identity | Only the authorized Vault for a store can call. Other callers get the same answer as for an unknown store. |
| Hardware limits | A Vault save makes two changes. TPM counters and storage have limited write endurance, so measure the expected use first. |
| Loss and replacement | A documented, deliberate recovery path for a failed device. Never reset a counter silently. |
