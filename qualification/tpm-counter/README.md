# Generation counter in a simulated TPM

Qualification only, for made-up data. It uses a simulated TPM on the same machine. A TPM with hardware behind it is refused, except the one that its owner has named.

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
| First set-up interrupted before its TPM write | Can be repeated; refused once any store is recorded |
| Write limit reached | Changes refused, reading still works, no TPM write |
| Wrong secret, 40 times | Refused, and the TPM did not lock |
| Vault's live chamber using this counter, whole disk restored | Refused (local check, not in this repository) |

## Wear

TPM memory survives a limited amount of writing. One Vault save makes **one** TPM write. Opening, reading and refused requests make none. The first version of the contract needed two writes per save, and was replaced for that reason.

| Basis | Vault saves | At 20 saves a day |
| --- | --- | --- |
| Minimum the TCG PC Client profile requires: 100 KB written over the TPM's life | about 3,100 | about 22 weeks |
| Low end measured on real chips in published research, 2016: about 300,000 | about 300,000 | about 41 years |

All stores share one TPM value, so the saves of every chamber count together. Makers often publish no figure. The first row divides the total by 32 bytes; real chips may write more internally.

The guaranteed minimum is small, so the counter keeps its own tally:

- The number of TPM writes is stored in the counter file. The TPM's digest covers it, so restoring an older file cannot lower it.
- Whoever opens the counter gives two numbers: when to warn and when to stop. `wear()` reports the writes made, the writes left and whether the warning point is reached.
- At the limit, registering and advancing are refused. Reading still works, so a chamber can still be opened. Raising the limit is a deliberate choice.
- `WriteLimit::profile_minimum()` warns at 2,500 writes and stops at 3,125. At 20 saves a day the warning comes about a month before the stop. Use it only when the maker gives no figure.

The tally has gaps. It does not know about writes by other software or by an earlier counter in the same TPM, so give a new counter only what is left. A crash between a TPM write that failed and the next successful one can lose that attempt from the tally.

## Interrupted set-up

If power fails during the first set-up, opening reports a missing TPM value. Run `set_up` again with the same index. Do not create the index again if it already exists. If set-up then reports that the counter is already set up, the first attempt did finish: open it instead.

## Limits

- **TPM owner.** Whoever has the TPM owner's authority and the value's secret can remove the value and create it again with an old digest. A test shows this. Many systems leave the owner authority without a password.
- **The secret** is a fixed test value here. The [service](../tpm-service/README.md) makes a random one and keeps it in a private file.
- **Firmware TPMs** keep their data in the motherboard's flash. Their resistance to physical rollback depends on the maker and model.
- **The caller** is a plain number here. The service gets it from the Linux kernel.
- **Losing the TPM** makes chambers refuse to open until a person deliberately restores a backup. Backups must exist before a real TPM is used.
- Simulated power cuts say nothing certain about real hardware.

## The name of a TPM

Every TPM has a key built into it, the endorsement key, whose seed never leaves it. The first 16 digits of that key's own digest are the TPM's name here, such as `tpm-0123456789abcdef`. No other TPM has the same one, and it stays when the TPM is cleared. Asking for it writes nothing.

The name identifies the computer, so treat it like a serial number and do not publish it.

## Once on a real TPM

On December 23, 2026, with its owner's approval, the counter ran on a laptop with a TPM in its firmware, with made-up data. The program for this was removed again; it is in the history, at 7765520.

- The counter survived a real restart. Older files were refused, and all 17 writes were counted.
- A save took about 75 milliseconds, at most 81.
- What others keep in that TPM was unchanged, and the counter was removed.

This was one TPM and one restart. It did not try the service, its installer or a power cut.

## Before a real TPM

Choose the write limit for that model, decide who holds the owner authority and the secret, document recovery, choose an index number that nothing else uses, and get the owner's approval for the specific machine.

## Run

Needs `swtpm`, `tpm2-tools`, the TSS 2 development files and Rust 1.99.1.

```sh
cargo +1.99.1 test --locked
```
