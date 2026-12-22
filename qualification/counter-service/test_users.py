"""Runs the program with different real users. Needs root, to become them.

Usage: test_users.py <program>

The user numbers do not have to exist on the machine.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

SERVICE, ANNA, BEN, STRANGER = 52001, 52002, 52003, 52004

assert os.geteuid() == 0, "this test needs root"
scratch = pathlib.Path(tempfile.mkdtemp(prefix="counter-users-"))
scratch.chmod(0o755)
program = scratch / "counter-service"
shutil.copy(sys.argv[1], program)
program.chmod(0o755)


def as_user(user, *words, **options):
    return subprocess.Popen([program, *map(str, words)], user=user, group=user, extra_groups=[],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **options)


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
finally:
    for process in running:
        process.kill()
        process.wait()
    shutil.rmtree(scratch)
print("user test passed")
