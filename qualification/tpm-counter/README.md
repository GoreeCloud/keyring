# Generation counter in a simulated TPM

Qualification only. It refuses any address except a TPM simulator on the same machine. Do not adapt it to a real TPM without the review listed below.

## Design

The current save of every store is kept in an ordinary file. One 32-byte TPM value holds the SHA-256 digest of that file, so one value covers every store. A change writes the new file first and then replaces the digest. That replacement is the moment the change happens. Restoring older files no longer matches the digest and is refused.

The TPM value is read and written through an HMAC session keyed by its own random secret, so the secret is never sent and a forged answer is refused.

## Results

| Situation | Outcome |
| --- | --- |
| Counter files restored from an older copy | Refused |
| Counter killed and TPM power cut at 30 random moments, repeated in every run | Every confirmed change survived |
| TPM reply lost | Resolved by reading back, or reported as unclear until reopened |
| TPM cleared or replaced | Reported as missing, never restarted silently |
| Wrong secret, 40 times | Refused, and the TPM did not lock |
| Vault's live chamber using this counter, whole disk restored | Refused (local check, not in this repository) |

## Wear

TPM memory survives a limited amount of writing. One Vault save makes **one** TPM write. Opening, reading and refused requests make none. The first version of the contract needed two writes per save, and was replaced for that reason.

| Basis | Vault saves | At 20 saves a day |
| --- | --- | --- |
| Minimum the TCG PC Client profile requires: 100 KB written over the TPM's life | about 3,100 | about 22 weeks |
| Low end measured on real chips in published research, 2016: about 300,000 | about 300,000 | about 41 years |

All stores share one TPM value, so the saves of every chamber count together. Makers often publish no figure. The first row divides the total by 32 bytes; real chips may write more internally.

The guaranteed minimum is still small. Before a real TPM is used, find the maker's figure for that model or decide on a limit, count the writes, and warn well before it is reached.

## Limits

- **TPM owner.** Whoever has the TPM owner's authority and the value's secret can remove the value and create it again with an old digest. A test shows this. Many systems leave the owner authority without a password.
- **The secret** is a fixed test value here. Keeping it is not solved.
- **Firmware TPMs** keep their data in the motherboard's flash. Their resistance to physical rollback depends on the maker and model.
- **The caller** is a plain number, not an authenticated identity.
- **Losing the TPM** makes chambers refuse to open until a person deliberately restores a backup. Backups must exist before a real TPM is used.
- Simulated power cuts say nothing certain about real hardware.

## Before a real TPM

Decide on a write limit for that model, decide who holds the owner authority and the secret, document recovery, choose an index number that nothing else uses, and get the owner's approval for the specific machine.

## Run

Needs `swtpm`, `tpm2-tools`, the TSS 2 development files and Rust 1.99.1.

```sh
cargo +1.99.1 test --locked
```
