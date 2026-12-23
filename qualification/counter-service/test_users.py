"""Runs the program with different real users. Needs root, to become them.

Usage: test_users.py <program> [<TPM service program>]

With the second program, that one serves, with a simulated TPM (swtpm), and must
also keep everything when it is killed and the TPM loses power.

The user numbers do not have to exist on the machine.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

SERVICE, ANNA, BEN, STRANGER = 52001, 52002, 52003, 52004

assert os.geteuid() == 0, "this test needs root"
scratch = pathlib.Path(tempfile.mkdtemp(prefix="counter-users-"))
scratch.chmod(0o755)
program = scratch / "counter-service"
shutil.copy(sys.argv[1], program)
program.chmod(0o755)
tpm_program = None
if len(sys.argv) > 2:
    tpm_program = scratch / "tpm-counter-service"
    shutil.copy(sys.argv[2], tpm_program)
    tpm_program.chmod(0o755)
PORT = 24321


def as_user(user, *words, run=program):
    return subprocess.Popen([run, *map(str, words)], user=user, group=user, extra_groups=[],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def power_on():
    chip = as_user(SERVICE, "socket", "--tpm2", "--flags", "not-need-init,startup-clear",
                   "--tpmstate", f"dir={chip_folder}", "--server", f"type=tcp,port={PORT},disconnect",
                   "--ctrl", f"type=tcp,port={PORT + 1}", run="swtpm")
    for _ in range(200):
        # Its two ports open one after the other. The kernel knows which ones do.
        listening = [line.split()[1] for line in open("/proc/net/tcp") if " 0A " in line]
        if all(any(own.endswith(f":{port:04X}") for own in listening) for port in (PORT, PORT + 1)):
            return chip
        time.sleep(0.01)
    raise AssertionError("the simulator did not start")


def tpm_service(task, *users):
    folders = [home, home] if task == "serve" else [home]
    return as_user(SERVICE, task, *folders, PORT, 2500, 3125, *users, run=tpm_program)


def refused(user, *words):
    done = as_user(user, *words, run="env")
    done.communicate(timeout=30)
    return done.returncode != 0


def folder_of(user, name):
    path = scratch / name
    path.mkdir(mode=0o755)
    os.chown(path, user, user)
    return path


def ask(user, *words, folder=None, server=SERVICE):
    done = as_user(user, "ask", folder or home, server, *words)
    return done.communicate(timeout=30)[0].strip()


def current(generation, save):
    return f"Current(Mark {{ generation: {generation}, save: {[save] * 24} }})"


def ready(process):
    assert "Ready" in process.stdout.readline()
    return process


running = []
try:
    home = folder_of(SERVICE, "service")
    if tpm_program:
        chip_folder = folder_of(SERVICE, "tpm")
        running.append(power_on())
        assert "ready" in tpm_service("set-up").communicate(timeout=30)[0]
        running.append(ready(tpm_service("serve", ANNA, BEN)))
    else:
        running.append(ready(as_user(SERVICE, "serve", home, ANNA, BEN)))

    # Each user has their own stores, and cannot tell what the other has.
    assert ask(ANNA, "register", 1, 1) == "Done"
    assert ask(BEN, "read", 1) == ask(BEN, "read", 2) == "Unknown"
    assert ask(BEN, "advance", 1, 1, 1, 2) == "Unknown"
    assert ask(BEN, "register", 1, 5) != "Done"
    assert ask(ANNA, "advance", 1, 1, 1, 2) == "Done"
    assert ask(ANNA, "read", 1) == current(2, 2)
    assert ask(BEN, "register", 2, 7) == "Done"
    assert ask(BEN, "read", 2) == current(1, 7)

    # Nobody else gets an answer. That includes root, who is not on the list.
    for user in (STRANGER, 0):
        assert ask(user, "read", 1) == "Unclear", user
        assert ask(user, "advance", 1, 2, 2, 3) == "Unclear", user
    assert ask(ANNA, "read", 1) == current(2, 2)

    # A user cannot put their own service in this one's place,
    for user in (ANNA, STRANGER):
        done = subprocess.run(["rm", "-f", home / "counter.sock"], user=user, group=user,
                              extra_groups=[], capture_output=True)
        assert done.returncode != 0
        assert "own" in as_user(user, "serve", home, ANNA).communicate(timeout=30)[0]
    # and one that runs somewhere else is not believed.
    trap = folder_of(BEN, "trap")
    running.append(ready(as_user(BEN, "serve", trap, ANNA)))
    assert ask(ANNA, "read", 1, folder=trap) == "WrongServer"
    assert ask(ANNA, "read", 1, folder=trap, server=BEN) == "Unknown"
    assert ask(ANNA, "read", 1) == current(2, 2)

    if tpm_program:
        # The counter's files are out of everybody else's reach.
        counter = home / "counter"
        for user in (ANNA, BEN, STRANGER):
            for words in (["ls", counter], ["cat", counter / "secret"], ["touch", counter / "new"],
                          ["mv", counter, home / "moved"], ["rm", "-rf", counter]):
                assert refused(user, *words), words
        old = scratch / "old"
        subprocess.run(["cp", "-a", counter, old], check=True)

        # Everything survives a sudden stop of the service and the TPM.
        for n in range(2, 6):
            assert ask(ANNA, "advance", 1, n, n, n + 1) == "Done"
            for process in reversed(running[:2]):
                process.kill()
                process.wait()
            running[0] = power_on()
            running[1] = ready(tpm_service("serve", ANNA, BEN))
            assert ask(ANNA, "read", 1) == current(n + 1, n + 1)
            assert ask(BEN, "read", 1) == "Unknown"
            assert ask(BEN, "read", 2) == current(1, 7)
            assert ask(STRANGER, "read", 1) == "Unclear"

        # Not even root can bring back an old state with the files alone.
        running[1].kill()
        running[1].wait()
        shutil.rmtree(counter)
        subprocess.run(["cp", "-a", old, counter], check=True)
        said = tpm_service("serve", ANNA, BEN).communicate(timeout=30)[0]
        assert "restored from a backup" in said, said
        assert ask(ANNA, "read", 1) == "Unreachable"
finally:
    for process in running:
        process.kill()
        process.wait()
    shutil.rmtree(scratch)
print("user test passed", "with a TPM" if tpm_program else "")
