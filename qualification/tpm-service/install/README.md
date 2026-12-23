# Installing the counter service

`setup.sh` installs, updates and removes the [counter service](../README.md) on Linux with systemd. **Test only, for made-up data.** It uses a simulated TPM: one that the kernel says has no hardware behind it. With a real TPM, `setup.sh` stops before it changes anything, unless you [name that TPM](#a-real-tpm).

## Use

As root, with the built program:

```sh
./setup.sh install <program> <TPM device> <user>...
./setup.sh update <program>
./setup.sh remove
./setup.sh remove --forget-counter
./setup.sh discard-lost-counter <program> <TPM device>
```

| Step | What happens |
| --- | --- |
| Install | Makes the user `gc-counter`, a counter if there is none, the settings and the service. If anything fails, it takes all of that away again. |
| Update | Replaces the program and the service file. If the new version does not start, the old one comes back. Settings and counter stay. |
| Remove | Takes the service away. **The counter stays**, with the user that owns it, and a later installation goes on with it. |
| Remove, forget the counter | Also clears the counter from the TPM, for good. Whatever relies on it can then only be opened after a deliberate recovery. It does nothing while the TPM does not answer. |
| Discard a lost counter | Clears a counter from the TPM although its files and its secret are gone. Only for a disk that was lost. It refuses while there is a counter on this machine. |

If an installation is cut off without a chance to clean up, run `remove` and install again.

**If the counter is lost,** [RECOVERY.md](RECOVERY.md) says what to do.

## A real TPM

Only with the approval of the computer's owner. First ask what the TPM is called, which changes nothing, and then name it:

```sh
./setup.sh name <program> <TPM device>
./setup.sh install --real-tpm <name> <program> <TPM device> <user>...
```

- No ordinary account may be in the group that can use the TPM, usually `tss`. Every program of such an account could delete the counter, and other things in the TPM too. `setup.sh` refuses to install then. It does not notice an account that is added later.
- The name belongs to one TPM. With another one, the service does not start, and `update` and `remove --forget-counter` stop before they change anything.
- `discard-lost-counter` takes `--real-tpm <name>` too. The other commands know the name from the settings.
- If the main board was replaced, the TPM has a new name. Use `remove`, delete `/var/lib/gc-counter`, and install again with the new name. Then [recover](RECOVERY.md) as for a new computer.

## One try

`try.sh` tries the service once on a computer with a TPM, with made-up data, and takes everything away again. It names the TPM itself. Put the two built programs next to it, `tpm-counter-service` and `counter-service`. It needs `tpm2-tools`.

```sh
sudo ./try.sh begin
sudo reboot
sudo ./try.sh finish
```

`begin` installs the service and saves a few times. `finish` checks that it started by itself with the right count, lets it crash once, offers it older files, and removes it. Both compare what others keep in the TPM. `sudo ./try.sh cancel` takes everything away at any time, also after a try that was cut off. What it says is kept in `report.txt`. It does nothing if the service is installed already.

## Where things are

| Place | Contents |
| --- | --- |
| `/usr/local/lib/gc-counter/` | The program |
| `/etc/systemd/system/gc-counter.service` | The service file |
| `/etc/gc-counter.conf` | Who may ask, the TPM's write limits, and the name of a real TPM |
| `/var/lib/gc-counter/` | The counter and its secret. Only the service and root can look inside. |
| `/run/gc-counter/counter.sock` | Where programs ask |

Include `/etc/gc-counter.conf` in backups, but not `/var/lib/gc-counter`: the TPM refuses an older copy of it.

## Sandbox

The service has no special rights, no network, and access to one device: the TPM, through the kernel's resource manager. It can write only to its own two folders and cannot see home folders or other users' processes. Crash dumps are off, because they could contain the secret.

## Tested

`test_install.py` runs on a virtual machine that GitHub deletes afterwards. swtpm plays the TPM behind the kernel's own TPM driver and resource manager.

- Wrong input, an account in the TPM's group, a device that is not a TPM, and access around the resource manager are refused, and nothing changes.
- Other users cannot read, replace or delete anything of the service.
- The sandbox is checked on the running service, not only in the file.
- The service is killed 40 times around a save, with the TPM running on. Most stops come before the answer. Every confirmed save survives, and nothing is left behind in the TPM.
- The TPM loses power together with the service, six times.
- One named TPM: a wrong or damaged name is refused, also later in the settings, and so is another TPM in the same place.
- Update, a bad update, removal, installing again with the kept counter, restored old files, and a TPM that is away or refuses.
- Recovery from a cleared TPM, from counter files that are too old, from a lost disk, and from a reached write limit.
- After removing everything, the files, accounts and TPM contents are as they were before. The same holds after installations that failed or were cut off at 28 different moments.

## Limits

- Not tried with a real TPM, or on any GoreeCloud computer. In the test, a simulated TPM is named. That a TPM with hardware is refused without a name is tested on the kernel's description of one, and was checked on one computer.
- The test does not restart the machine. It checks that the service is set to start with it.
- Tried on Ubuntu 24.04 only. Other systems need systemd and the TPM device in a group of its own, which the package `tpm-udev` arranges.
- Restarting the service resets its limit on fast changes. Only root can restart it.
- Clearing a TPM in the firmware settings also deletes the counter. The service then refuses to start, and a person has to [recover](RECOVERY.md).
- `discard-lost-counter` recognizes a counter by its number and its exact form. That does not prove who made it.

## Test

It changes the system, so run it only on a machine that you can throw away:

```sh
sudo modprobe tpm_vtpm_proxy
sudo GC_THROWAWAY_MACHINE=yes python3 -I test_install.py <TPM service program> <asking program>
```
