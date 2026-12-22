# Counter service

A small local service that keeps Vault's generation counter for several users of one machine. **Test only:** the counter is kept in memory, is forgotten when the service stops, and protects nothing.

## Why a service

A counter in a user's own files can be put back by any program that the user runs. A service that runs as its own user keeps it out of their reach. It is also the only one that needs access to the TPM.

## Who is asking

The Linux kernel records which user made a connection. The service asks the kernel, never the caller.

| Rule | Tested with |
| --- | --- |
| Only listed users get an answer. Everybody else, root included, is disconnected without a word. | Real users |
| Each user sees only their own stores. A store of somebody else looks the same as one that does not exist. | Real users |
| A program checks that the service runs as the expected user before it asks. | Real users |
| Nobody else can put a socket in the service's place. | Real users |

**It knows the user, not the program.** Two ordinary programs of the same user can control each other on Linux, so the service cannot tell them apart in a way that would hold. A program that runs as Vault's user could advance Vault's counter and so make Vault refuse its own newest save. It could not bring an old save back. Programs that must be kept apart need their own users or a sandbox.

## Other rules

- **Strict order.** Requests are taken one at a time, in the order of their connections. So a change that a program gave up on can never happen after a later question was answered. Vault depends on this.
- **Half a second to ask.** A slow or silent caller is cut off, and what they did not finish asking is not done.
- **A limit on changes.** 30 at once, then one more every five minutes. Otherwise a program that saves without end would wear out a TPM within minutes. Reading and refused requests are free. Changes that failed in the hardware count, because they may have worn it.
- **64 stores for each user**, so that nobody can take all the room.
- **Fixed-size messages.** Anything unexpected is refused.

## Limits

- The program here keeps the counter in memory. [Another one](../tpm-service/README.md) joins the service with a simulated TPM.
- Root can do anything on the machine, including becoming a listed user.
- A listed user can slow the others down by connecting again and again.
- Registering a label that another user already has is refused, which shows that it exists. Labels are random, so only someone who has seen that chamber file could ask.
- Users in containers can appear under other numbers. The number Linux uses for an unknown user is never allowed.
- Vault does not use the service yet. It would need to treat "too many changes, try later" as a save that was not made.
- There is no installer, no system service file and no protection by a sandbox yet. Linux only.

## Codi

Services belong in Codi once it has networking and concurrency, which is phase 4 of its roadmap. Until then this one is written in Rust.

## Test

```sh
cargo +1.99.1 test --locked
cargo +1.99.1 build --locked
sudo python3 -I test_users.py target/debug/counter-service
```

The last test starts the program as four different users, so it needs root. Run it in a throwaway container or virtual machine.
