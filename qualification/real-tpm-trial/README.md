# One short trial on a real TPM

This tries the [counter](../tpm-counter/README.md) once on a real TPM, with made-up data. It protects nothing, and nothing stays behind.

**Only with the approval of the computer's owner.** The service and its installer still refuse every real TPM. Only this package is built with the feature `real-tpm`.

## What it does

| Step | Writes to the TPM |
| --- | --- |
| `begin`: check that the number is free, make a counter, save 11 times | About 13 |
| The owner restarts the computer | None |
| `finish`: check that the counter survived, save 4 times, refuse older files, remove everything | 4, and the removal |

The program stops by itself at 25 writes. The least that a TPM of this kind must survive is about 3,100.

`cancel` takes everything away at any time, also after an interruption or without the counter's files.

## What it does not touch

`trial.sh` lists what others keep in the TPM before, during and after, and says so if anything changed. It compares what each value and key is. It cannot see what is in them. A computer's firmware may change values of its own when it starts, so a change across the restart is shown but does not stop the trial.

If the number of the counter is taken, the trial stops and leaves that value alone.

Root is only used to join the group that may use the TPM. After that, the script runs as the user who called `sudo`, without special rights.

## Run

Build it as an ordinary user, and put the program beside `trial.sh`:

```sh
cargo +1.99.1 build --locked --release
cp target/release/real-tpm-trial .
sudo ./trial.sh begin
sudo reboot
sudo ./trial.sh finish
```

It needs `tpm2-tools` and `util-linux`. What it says is also kept in `report.txt`, without secrets. The report names what is in the TPM, so do not publish it.

## Tested

`test_trial.py` runs on a virtual machine that GitHub deletes afterwards, with a simulated TPM that already holds values and a key of somebody else and has an unknown lockout password. The restart is only simulated there: the TPM loses power, and the script is told that the computer started again.

- The whole trial, wrong order, and running as root without `sudo`.
- `cancel` at once, without the counter's files, and after damage.
- Cut off 14 times during `begin`. Each time `cancel` left the TPM as it was.
- The number belongs to somebody else, and somebody else's value changes in between.

## Result on a real TPM

Run once, on December 23, 2026, on a laptop with a TPM in its firmware, with its owner's approval:

- The counter survived a real restart. Older files were refused, and every write was counted: 17.
- A save took about 75 milliseconds, at most 81.
- What others keep in that TPM was the same before, after the restart, and at the end. The counter was removed.

## Limits

- One TPM says nothing about other models, and one restart nothing about years of use.
- It does not try the service, the installer or a power cut on the real computer.
