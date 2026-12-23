# Counter service with a TPM

The [counter service](../counter-service/README.md) with the [TPM counter](../tpm-counter/README.md) behind it. **Test only, for made-up data:** it uses a simulated TPM on the same machine. A real one is refused, except the one that its owner has [named](../tpm-counter/README.md#the-name-of-a-tpm). The service checks the name each time it starts. An [installer](install/README.md) is tested on throwaway machines. The service is not installed on any real computer, and Vault does not use it.

## What it adds

- **Set-up.** `set-up` makes a private folder, a random secret for the TPM value, and an empty counter. If the counter is there already it changes nothing, and it can be repeated if it was interrupted.
- **Forgetting.** `forget` deletes the counter from the TPM and then its files, but only if they belong together. `discard-lost` clears a counter whose files are gone. [Recovery](install/RECOVERY.md) needs both.
- **Recovery without a restart.** After an unclear TPM write the counter refuses everything until it is opened again. The service does that before it answers the next request.
- **No guesses.** While the TPM does not answer, every request is answered with "unavailable", also questions about wear and room.
- **A reason.** If it cannot start, it says why: files restored from a backup, a cleared TPM, a damaged secret, or no answer.

## Answers to a change

| Answer | Did it happen? | What to do |
| --- | --- | --- |
| Done | Yes | Nothing |
| Later | No | Try again later |
| Exhausted | No | The TPM's write limit is reached |
| Unavailable, or no answer | Unknown | Ask what is current before doing anything else |

## Tested

| Situation | Result |
| --- | --- |
| Shared contract cases, with a power cut between stores | All pass |
| Service killed and TPM power cut at 30 moments | Every confirmed change survived |
| Each message of a save lost in turn: command or reply, briefly or until repaired | Recovered every time without a restart. No answer turned out to be wrong, and nothing was written twice |
| TPM power cut while the service runs | "Unavailable", then normal again |
| TPM stuck while a caller gives up and asks again | What the caller is told next stays true |
| Older files restored, before the start or under a running service | Refused |
| Disk cannot be written | "Later", and nothing changed |
| Different real users, across four sudden stops | Each keeps only their own stores. Nobody else can read, move or delete the counter's files |

## Needs a resource manager

A connection that breaks in the middle of a command can leave a session in the TPM. The simulator has room for three. After that it refuses everything until it is restarted, and a test shows this. The resource manager in Linux, `/dev/tpmrm0`, removes such leftovers. The simulator has none, so the test for lost messages does that part itself. **A real TPM must only be used through the resource manager.** The [installation test](install/README.md) uses the kernel's own one, and there nothing was left behind.

## Limits

- The service has not used a real TPM. The [counter alone](../tpm-counter/README.md#once-on-a-real-tpm) did once. Simulated power cuts say nothing certain about real hardware.
- The secret is a file that only the service's user and root can read. It is not cleared from memory after use.
- The limit on changes is kept in memory, so restarting the service starts it again. The TPM's own write limit is not affected.
- The simulator is reached over a local network port that every user can open. A real TPM device would belong to the service only.
- A stuck TPM holds up everybody until it answers.
- The limits of the two parts still apply. Read their pages too.

## Test

Needs `swtpm`, the TSS 2 development files and Rust 1.99.1.

```sh
cargo +1.99.1 test --locked
```

The test with different real users needs root, so run it in a throwaway container or virtual machine. From `qualification/`, after `cargo build` in both packages:

```sh
sudo python3 -I counter-service/test_users.py counter-service/target/debug/counter-service tpm-service/target/debug/tpm-counter-service
```
