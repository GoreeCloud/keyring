# When the counter is lost

**Test only, like the service itself.** These steps have been tried with simulated TPMs and made-up data.

The counter tells Vault which save is the newest. If the counter is lost, no chamber opens by itself, because Vault can no longer tell a new file from an old one. **Your passwords are not lost.** You need two things:

- a copy of each chamber file, from this computer, another device or a server;
- the passphrase, or the recovery key that you wrote down.

The counter itself needs no backup. An older copy of it is useless, because the TPM refuses it.

## Which case is it?

`journalctl -u gc-counter` or `setup.sh install` says one of these:

| Message | What happened | Go to |
| --- | --- | --- |
| "The TPM does not hold this counter" | The TPM was cleared, or the main board was replaced | A |
| "The counter's files are older than the TPM says" | Files were restored from a backup, or are damaged | B |
| "The TPM still holds a counter, but its files are not here" | The disk was lost or replaced | C |
| None, it is a new computer | The old computer is gone | D |
| "This is not the TPM that was named" | A real TPM that had been named was replaced, usually with the main board | [Install again with the new name](README.md#a-real-tpm) |
| "The TPM does not answer" | Often only for a moment. Restart the computer before you do anything else | |

If a chamber refuses more saves because the write limit is reached, see [the limit](#the-write-limit-is-reached). Nothing is lost then.

## 1. Make a new counter

As root, in this folder:

**A. The TPM was cleared.**

```sh
./setup.sh remove --forget-counter
./setup.sh install <program> <TPM device> <user>...
```

**B. The files are too old.** First look for the newest `/var/lib/gc-counter/counter`. If you moved or replaced it a moment ago, put it back and start the service: nothing else is needed. If it is gone, use the two commands of case A.

With a real TPM, add `--real-tpm <name>` after `install` and `discard-lost-counter`.

**C. The disk was lost.** Be sure that the files are gone for good, because this cannot be undone:

```sh
./setup.sh discard-lost-counter <program> <TPM device>
./setup.sh install <program> <TPM device> <user>...
```

**D. A new computer.** Only the second command of case C.

## 2. Open the chambers again

For each chamber, choose to restore it from a copy in Vault. Vault shows what the copy holds and how often it had been saved.

**Take a moment here.** This is the one time when nothing can check for you whether a copy is the newest. Compare the copies you have, and look for something you changed recently. If somebody else may have had access to the computer or the server, be suspicious of a copy that lacks a recent change.

Vault makes a new file from the copy. The copy stays as it is, and the new counter protects the new file from the first save on.

## 3. Afterwards

- If the old computer or disk was stolen, use "I lost a device" in Vault and change the passwords that it lists.
- `remove --forget-counter` says how often the old counter had written to the TPM. If the TPM is the same one, take that number off `GC_WARN` and `GC_STOP` in `/etc/gc-counter.conf`, and restart the service. In case C the number is not known. The changed limits then have to be a careful guess.

## The write limit is reached

Chambers still open, but refuse new saves. The limit protects the TPM, which survives only so many writes. A person can raise it: change `GC_STOP` in `/etc/gc-counter.conf` to a higher number, `GC_WARN` too, and run `systemctl restart gc-counter`. How far is safe depends on the TPM. Making a new counter does not help, because the wear stays.

## What has been tried

| Case | Service on a throwaway machine | With Vault's real chamber file |
| --- | --- | --- |
| A. TPM cleared | Yes | Yes |
| B. Files too old | Yes | Yes |
| C. Disk lost | Yes | Yes |
| D. New computer | Every installation test | Yes, with the recovery key |
| Write limit reached | Yes | No |

The tests with Vault's chamber file ran on one computer and are not part of this repository. They called Vault's restore function directly, because Vault has no screen for it that works with this service yet.
