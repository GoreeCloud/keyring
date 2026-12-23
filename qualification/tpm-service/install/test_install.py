"""Installs, breaks, updates and removes the service on a machine that is thrown
away afterwards. It changes the system, so never run it on one that matters.

Usage: GC_THROWAWAY_MACHINE=yes test_install.py <TPM service program> <asking program>

Needs root, systemd, swtpm, tpm2-tools and the kernel module tpm_vtpm_proxy. The
simulated TPM then looks like a device, with the kernel's own resource manager.
"""
import hashlib
import os
import pathlib
import pwd
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

assert os.geteuid() == 0, "this test needs root"
assert os.environ.get("GC_THROWAWAY_MACHINE") == "yes", "read the first lines of this file"
SOURCE = pathlib.Path(__file__).resolve().parent
PROGRAM, CLIENT = (pathlib.Path(word).resolve() for word in sys.argv[1:3])
STATE = pathlib.Path("/var/lib/gc-counter")
INSTALLED = pathlib.Path("/usr/local/lib/gc-counter/gc-counter")
UNIT = pathlib.Path("/etc/systemd/system/gc-counter.service")
CONF = pathlib.Path("/etc/gc-counter.conf")
SOCKETS = pathlib.Path("/run/gc-counter")
assert not any(path.exists() for path in (STATE, INSTALLED, UNIT, CONF)), "installed already"


def run(*words, ok=True, **options):
    done = subprocess.run([str(word) for word in words], text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=120, **options)
    assert ok is None or (done.returncode == 0) == ok, (words, done.returncode, done.stdout)
    return done.stdout.strip()


START = time.monotonic()


def step(text):
    print(f"{time.monotonic() - START:5.0f} s  {text}", flush=True)


def setup(*words, ok=True):
    return run(SETUP, *words, ok=ok)


def systemctl(*words, ok=True):
    return run("systemctl", *words, ok=ok)


def show(what):
    return systemctl("show", "gc-counter", "--value", "-p", what)


scratch = pathlib.Path(tempfile.mkdtemp(prefix="install-test-"))
scratch.chmod(0o755)
# Where other users can read it, unlike the folder that it came from.
SETUP = shutil.copytree(SOURCE, scratch / "install") / "setup.sh"
client = scratch / "ask"
shutil.copy(CLIENT, client)
client.chmod(0o755)
chip_folder = scratch / "chip"
chip_folder.mkdir()
chip = None


def power_on():
    """A simulated TPM that the kernel offers as /dev/tpmN and /dev/tpmrmN."""
    global chip
    log = scratch / "chip.log"
    with log.open("w") as out:
        chip = subprocess.Popen(["swtpm", "chardev", "--tpm2", "--vtpm-proxy", "--tpmstate",
                                 f"dir={chip_folder}"], stdout=out, stderr=out)
    for _ in range(300):
        found = re.search(r"/dev/tpm(\d+)", log.read_text())
        made = pathlib.Path(f"/dev/tpmrm{found[1]}") if found else None
        # udev gives it to its group a moment after it appears.
        if made and made.exists() and made.stat().st_gid != 0:
            return found[1]
        assert chip.poll() is None, log.read_text()
        time.sleep(0.02)
    raise AssertionError("no simulated TPM: " + log.read_text())


def cut_power():
    chip.kill()
    chip.wait()
    for _ in range(300):
        if not pathlib.Path(device).exists():
            return
        time.sleep(0.02)
    raise AssertionError("the device stayed")


def ask(user, *words, wait=True):
    asking = subprocess.Popen([client, "ask", SOCKETS, str(service_number), *map(str, words)],
                              user=user, group=user, extra_groups=[], text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return asking.communicate(timeout=60)[0].strip() if wait else asking


def current(generation):
    return f"Current(Mark {{ generation: {generation}, save: {[generation] * 24} }})"


def generation(user="gct-anna"):
    said = ask(user, "read", 1)
    found = re.match(r"Current\(Mark \{ generation: (\d+),", said)
    assert found and said == current(int(found[1])), said
    return int(found[1])


def traces():
    """Everything of this service on the system, and the accounts."""
    found = set()
    for place in ("/etc", "/usr/local", "/var/lib", "/var/cache", "/run", "/tmp", "/root", "/home"):
        for folder, folders, files in os.walk(place):
            folders[:] = [f for f in folders if not (folder == "/run" and f == "user")]
            found.update(f"{folder}/{n}" for n in folders + files if "gc-counter" in n)
    accounts = {name: pathlib.Path(name).read_text()
                for name in ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow")}
    return found, accounts, run("tpm2_getcap", "-T", f"device:{device}", "handles-nv-index")


def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def crash_and_start(more=lambda: None):
    pid = show("MainPID")
    systemctl("kill", "--signal=KILL", "gc-counter")
    # While it is still ending, it holds the old device, and a new one would get
    # another number.
    while pathlib.Path(f"/proc/{pid}/fd").exists():
        time.sleep(0.001)
    more()
    # It may be waiting to start again by itself. That has its own test.
    systemctl("stop", "gc-counter", ok=None)
    systemctl("reset-failed", "gc-counter", ok=None)
    systemctl("start", "gc-counter")


service_number = 0
try:
    for name in ("gct-anna", "gct-ben", "gct-other"):
        run("useradd", "--no-create-home", "--shell", "/usr/sbin/nologin", name)
    number = power_on()
    device = f"/dev/tpmrm{number}"
    clean = traces()
    step(f"a simulated TPM behind the kernel's resource manager: {device}")

    step("refused without changing anything")
    for words in (["install"], ["install", PROGRAM, device], ["nonsense"],
                  ["install", PROGRAM, device, "gct-nobody-has-this"],
                  ["install", PROGRAM, f"/dev/tpm{number}", "gct-anna"],
                  ["install", PROGRAM, "/dev/null", "gct-anna"],
                  ["install", "/bin/false", device, "gct-anna"],
                  ["update", PROGRAM]):
        setup(*words, ok=False)
        assert traces() == clean, words
    assert "Usage" in run(SETUP, "remove", ok=False, user="gct-anna", group="gct-anna")
    group = pathlib.Path(device).group()
    run("gpasswd", "-a", "gct-other", group)
    said = setup("install", PROGRAM, device, "gct-anna", ok=False)
    assert "could delete the counter: gct-other" in said, said
    run("gpasswd", "-d", "gct-other", group)
    assert traces() == clean

    step("install")
    said = setup("install", PROGRAM, device, "gct-anna", "gct-ben")
    service_number = pwd.getpwnam("gc-counter").pw_uid
    assert str(service_number) in said
    assert systemctl("is-enabled", "gc-counter") == "enabled"
    assert ask("gct-anna", "register", 1, 1) == "Done"
    assert ask("gct-ben", "read", 1) == "Unknown"
    assert ask("gct-ben", "register", 2, 1) == "Done"
    for user in ("gct-other", "root"):
        assert ask(user, "read", 1) == "Unclear", user
    assert "Wear(3122, false)" == ask("gct-anna", "wear")
    setup("install", PROGRAM, device, "gct-anna", ok=False)
    assert generation() == 1

    step("other users cannot reach what belongs to the service")
    for user in ("gct-anna", "gct-other"):
        for words in (["ls", STATE], ["cat", STATE / "counter/secret"], ["touch", STATE / "x"],
                      ["rm", "-f", SOCKETS / "counter.sock"], ["touch", SOCKETS / "x"],
                      ["touch", INSTALLED], ["touch", UNIT], ["touch", CONF],
                      ["dd", f"if={device}", "count=0"], ["kill", show("MainPID")]):
            run("env", *words, ok=False, user=user, group=user, extra_groups=[])
    assert (SOCKETS / "counter.sock").is_socket()

    step("the sandbox is really there")
    pid = show("MainPID")
    status = dict(re.findall(r"^(\w+):\s*(.*)$", pathlib.Path(f"/proc/{pid}/status").read_text(), re.M))
    assert status["Uid"].split() == [str(service_number)] * 4, status["Uid"]
    for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        assert int(status[name], 16) == 0, name
    assert status["NoNewPrivs"] == "1" and status["Seccomp"] == "2"
    limits = pathlib.Path(f"/proc/{pid}/limits").read_text()
    assert re.search(r"Max core file size +0 +0 ", limits), limits
    cards = pathlib.Path(f"/proc/{pid}/net/dev").read_text().splitlines()[2:]
    assert [line.split(":")[0].strip() for line in cards] == ["lo"]
    inside = ["nsenter", "-t", pid, "-m", "--"]
    mounts = pathlib.Path(f"/proc/{pid}/mountinfo").read_text()
    writable = {line.split()[4] for line in mounts.splitlines() if "rw" in line.split()[5].split(",")}
    assert not writable & {"/", "/etc", "/usr", "/var", "/home", "/root"}, writable
    assert str(STATE) in writable, writable
    assert run(*inside, "ls", "-A", "/home") == "" == run(*inside, "ls", "-A", "/root")
    score = run("systemd-analyze", "security", "--no-pager", "gc-counter").splitlines()[-1]
    print(score)
    assert float(re.search(r"(\d+\.\d+) (OK|SAFE)?", score)[1]) <= 2.0, score

    step("stopped in the middle of 40 saves, with the TPM running on")
    unheard = 0
    for turn in range(40):
        before = generation()
        saving = ask("gct-anna", "advance", 1, before, before, before + 1, wait=False)
        time.sleep(turn * 0.0007)
        crash_and_start()
        said = saving.communicate(timeout=60)[0].strip()
        after = generation()
        assert after in ((before + 1,) if said == "Done" else (before, before + 1)), (said, before, after)
        unheard += said == "Unclear"
    print(f"{unheard} of 40 stops came before the answer")
    left = run("tpm2_getcap", "-T", f"device:/dev/tpm{number}", "handles-loaded-session")
    assert left == "", f"left in the TPM: {left}"

    step("the TPM loses power too")
    for turn in range(6):
        before = generation()
        saving = ask("gct-anna", "advance", 1, before, before, before + 1, wait=False)
        time.sleep(turn * 0.004)

        def both():
            cut_power()
            assert f"/dev/tpmrm{power_on()}" == device
        crash_and_start(both)
        said = saving.communicate(timeout=60)[0].strip()
        after = generation()
        assert after in ((before + 1,) if said == "Done" else (before, before + 1)), (said, before, after)
        assert ask("gct-ben", "read", 2) == current(1)

    step("it starts again by itself after a crash")
    old_pid = show("MainPID")
    systemctl("kill", "--signal=KILL", "gc-counter")
    for _ in range(200):
        if systemctl("is-active", "gc-counter", ok=None) == "active" and show("MainPID") != old_pid:
            break
        time.sleep(0.1)
    before = generation()

    step("update, and a bad update")
    newer, bad = scratch / "newer", scratch / "bad"
    newer.write_bytes(PROGRAM.read_bytes() + b"\n newer")
    bad.write_text('#!/bin/sh\n[ "$1" = check ] || exit 1\n')
    newer.chmod(0o755)
    bad.chmod(0o755)
    settings = CONF.read_text()
    setup("update", newer)
    assert digest(f"/proc/{show('MainPID')}/exe") == digest(newer) != digest(PROGRAM)
    assert generation() == before
    assert "old one runs again" in setup("update", bad, ok=False)
    setup("update", "/bin/false", ok=False)
    assert digest(f"/proc/{show('MainPID')}/exe") == digest(newer)
    assert generation() == before and CONF.read_text() == settings
    assert sorted(p.name for p in INSTALLED.parent.iterdir()) == ["gc-counter"]
    assert not list(UNIT.parent.glob("gc-counter.service?*"))

    step("remove, and install again with the kept counter")
    setup("remove")
    assert systemctl("is-active", "gc-counter", ok=None) != "active"
    assert not any(path.exists() for path in (INSTALLED.parent, UNIT, CONF, SOCKETS))
    assert STATE.stat().st_uid == service_number and STATE.stat().st_mode & 0o777 == 0o700
    assert "Install it again" in setup("remove", "--forget-counter", ok=False)
    setup("install", PROGRAM, device, "gct-anna", "gct-ben")
    assert generation() == before

    step("older files are refused after an installation as well")
    systemctl("stop", "gc-counter")
    old = scratch / "old"
    run("cp", "-a", STATE / "counter", old)
    systemctl("start", "gc-counter")
    assert ask("gct-anna", "advance", 1, before, before, before + 1) == "Done"
    systemctl("stop", "gc-counter")
    run("mv", STATE / "counter", scratch / "newest")
    run("cp", "-a", old, STATE / "counter")
    systemctl("start", "gc-counter", ok=False)
    assert "restored from a backup" in run("journalctl", "-u", "gc-counter", "-n", "30", "-o", "cat")
    systemctl("stop", "gc-counter")
    shutil.rmtree(STATE / "counter")
    run("mv", scratch / "newest", STATE / "counter")
    systemctl("reset-failed", "gc-counter")
    systemctl("start", "gc-counter")
    assert generation() == before + 1

    step("nothing is forgotten while the TPM is away")
    cut_power()
    setup("remove", "--forget-counter", ok=False)
    assert (STATE / "counter/secret").exists()
    # While the service holds the old device, a new one gets another number.
    systemctl("stop", "gc-counter")
    assert f"/dev/tpmrm{power_on()}" == device
    systemctl("reset-failed", "gc-counter", ok=None)
    systemctl("start", "gc-counter")
    assert generation() == before + 1

    step("nor while the TPM refuses")
    secret = STATE / "counter/secret"
    good = secret.read_bytes()
    systemctl("stop", "gc-counter")
    secret.write_bytes(bytes(32))
    assert "Nothing was removed" in setup("remove", "--forget-counter", ok=False)
    assert secret.exists() and UNIT.exists() and INSTALLED.exists()
    systemctl("stop", "gc-counter")
    secret.write_bytes(good)
    systemctl("reset-failed", "gc-counter", ok=None)
    systemctl("start", "gc-counter")
    assert generation() == before + 1

    step("remove everything")
    setup("remove", "--forget-counter")
    assert traces() == clean, (traces()[0], traces()[2])
    setup("remove")
    setup("remove", "--forget-counter")
    assert traces() == clean

    def installed_with_a_save():
        setup("install", PROGRAM, device, "gct-anna", "gct-ben")
        number = pwd.getpwnam("gc-counter").pw_uid
        globals()["service_number"] = number
        assert ask("gct-anna", "read", 1) == "Unknown", "a new counter knows no store"
        assert ask("gct-anna", "register", 1, 1) == "Done"

    step("recovery: the TPM was cleared, or the main board replaced")
    installed_with_a_save()
    systemctl("stop", "gc-counter")
    cut_power()
    shutil.rmtree(chip_folder)
    chip_folder.mkdir()
    assert f"/dev/tpmrm{power_on()}" == device
    systemctl("start", "gc-counter", ok=False)
    assert "does not hold this counter" in run("journalctl", "-u", "gc-counter", "-n", "30", "-o", "cat")
    systemctl("stop", "gc-counter")
    setup("remove", "--forget-counter")
    installed_with_a_save()

    step("recovery: only an older copy of the files is left")
    systemctl("stop", "gc-counter")
    shutil.rmtree(old)
    run("cp", "-a", STATE / "counter", old)
    systemctl("start", "gc-counter")
    assert ask("gct-anna", "advance", 1, 1, 1, 2) == "Done"
    systemctl("stop", "gc-counter")
    shutil.rmtree(STATE / "counter")
    run("cp", "-a", old, STATE / "counter")
    systemctl("start", "gc-counter", ok=False)
    systemctl("stop", "gc-counter")
    setup("remove", "--forget-counter")
    installed_with_a_save()

    step("recovery: the disk is lost, the TPM is not")
    setup("discard-lost-counter", PROGRAM, device, ok=False)
    setup("remove")
    setup("discard-lost-counter", PROGRAM, device, ok=False)
    shutil.rmtree(STATE)
    run("userdel", "gc-counter")
    orphan = traces()
    assert orphan[:2] == clean[:2] and orphan[2] != clean[2]
    assert "files are not here" in setup("install", PROGRAM, device, "gct-anna", ok=False)
    assert traces() == orphan, "a refused installation leaves nothing"
    setup("discard-lost-counter", ok=False)
    setup("discard-lost-counter", "/bin/false", device, ok=False)
    assert traces() == orphan
    setup("discard-lost-counter", PROGRAM, device)
    assert traces() == clean
    setup("discard-lost-counter", PROGRAM, device, ok=False)
    installed_with_a_save()

    step("recovery: the write limit is reached")
    settings = CONF.read_text()
    CONF.write_text(settings.replace("GC_WARN=2500", "GC_WARN=1").replace("GC_STOP=3125", "GC_STOP=2"))
    systemctl("restart", "gc-counter")
    assert ask("gct-anna", "advance", 1, 1, 1, 2) == "Exhausted"
    assert generation() == 1
    CONF.write_text(settings)
    systemctl("restart", "gc-counter")
    assert ask("gct-anna", "advance", 1, 1, 1, 2) == "Done"
    assert "had written 3 times" in setup("remove", "--forget-counter")
    assert traces() == clean, (traces()[0], traces()[2])

    step("one named TPM, and no other")
    name = setup("name", PROGRAM, device)
    assert re.fullmatch(r"tpm-[0-9a-f]{16}", name), name
    assert setup("name", PROGRAM, device) == name and traces() == clean
    wrong = "tpm-" + "0" * 16
    other, no_name = "not the TPM that was named", "First ask for the TPM's name"
    for words, why in (([], no_name), ([""], no_name), (["$(id)"], no_name), ([name + " x"], no_name),
                       ([wrong], other), ([name[:-1]], other), ([name + "0"], other)):
        said = setup("install", "--real-tpm", *words, PROGRAM, device, "gct-anna", ok=False)
        assert why in said and "undone" not in said, (words, said)
        assert traces() == clean, words
    setup("install", "--real-tpm", name, PROGRAM, device, "gct-anna")
    service_number = pwd.getpwnam("gc-counter").pw_uid
    assert f'GC_NAMED="--real-tpm {name}"' in CONF.read_text()
    running = pathlib.Path(f"/proc/{show('MainPID')}/cmdline").read_bytes().split(b"\0")
    assert running[1:3] == [b"--real-tpm", name.encode()], running
    assert ask("gct-anna", "register", 1, 1) == "Done"
    setup("update", newer)
    assert generation() == 1 and name in CONF.read_text()
    settings = CONF.read_text()
    CONF.write_text(settings.replace(name, wrong))
    systemctl("restart", "gc-counter", ok=False)
    assert "not the TPM that was named" in run("journalctl", "-u", "gc-counter", "-n", "30", "-o", "cat")
    setup("update", newer, ok=False)
    setup("remove", "--forget-counter", ok=False)
    assert (STATE / "counter/secret").exists()
    CONF.write_text(settings)
    systemctl("reset-failed", "gc-counter", ok=None)
    systemctl("start", "gc-counter")
    assert ask("gct-anna", "advance", 1, 1, 1, 2) == "Done"
    # The main board is replaced, and with it the TPM. As README.md says.
    systemctl("stop", "gc-counter")
    cut_power()
    first_chip = scratch / "first-chip"
    chip_folder.rename(first_chip)
    chip_folder.mkdir()
    assert f"/dev/tpmrm{power_on()}" == device
    new_name = setup("name", PROGRAM, device)
    assert new_name != name
    systemctl("start", "gc-counter", ok=False)
    systemctl("stop", "gc-counter")
    setup("remove", "--forget-counter", ok=False)
    setup("remove")
    shutil.rmtree(STATE)
    setup("install", "--real-tpm", new_name, PROGRAM, device, "gct-anna")
    service_number = pwd.getpwnam("gc-counter").pw_uid
    assert ask("gct-anna", "read", 1) == "Unknown", "a new counter knows no store"
    assert ask("gct-anna", "register", 1, 1) == "Done"
    setup("remove", "--forget-counter")
    # The first TPM comes back. It still holds a counter, but the files are gone.
    cut_power()
    shutil.rmtree(chip_folder)
    first_chip.rename(chip_folder)
    assert f"/dev/tpmrm{power_on()}" == device
    assert setup("name", PROGRAM, device) == name and traces()[2] != clean[2]
    setup("discard-lost-counter", "--real-tpm", wrong, PROGRAM, device, ok=False)
    setup("discard-lost-counter", "--real-tpm", name, PROGRAM, device)
    assert traces() == clean, (traces()[0], traces()[2])

    step("an installation that fails or is interrupted leaves nothing")
    half, copy = scratch / "half", scratch / "program"
    shutil.copy(PROGRAM, copy)
    half.write_text(f'#!/bin/sh\n[ "$1" != serve ] || exit 1\nexec {copy} "$@"\n')
    half.chmod(0o755)
    assert "undone" in setup("install", half, device, "gct-anna", ok=False)
    assert traces() == clean, (traces()[0], traces()[2])
    finished = 0
    for turn in range(16):
        going = subprocess.Popen([SETUP, "install", PROGRAM, device, "gct-anna"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(turn * 0.06)
        going.send_signal(signal.SIGTERM)
        if going.wait(timeout=60) == 0:
            finished += 1
            setup("remove", "--forget-counter")
        assert traces() == clean, (turn, traces()[0], traces()[2])
    print(f"{finished} of 16 were finished before the interruption")
    # Without a chance to clean up, removing and installing again puts it right.
    for turn in range(12):
        going = subprocess.Popen([SETUP, "install", PROGRAM, device, "gct-anna"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.02 + turn * 0.06)
        going.kill()
        going.wait()
        time.sleep(0.5)
        setup("remove")
        setup("install", PROGRAM, device, "gct-anna")
        service_number = pwd.getpwnam("gc-counter").pw_uid
        assert ask("gct-anna", "register", 1, 1) == "Done", turn
        setup("remove", "--forget-counter")
        assert traces() == clean, (turn, traces()[0], traces()[2])

    step("one try, as its owner would run it")
    assert device == "/dev/tpmrm0"
    kit = SETUP.parent
    shutil.copy(PROGRAM, kit / "tpm-counter-service")
    shutil.copy(CLIENT, kit / "counter-service")
    anna = pwd.getpwnam("gct-anna")
    os.chown(kit, anna.pw_uid, anna.pw_gid)
    TRY, NOTES = kit / "try.sh", pathlib.Path("/var/lib/gc-counter-try")
    as_anna = {**os.environ, "SUDO_UID": str(anna.pw_uid), "SUDO_GID": str(anna.pw_gid),
               "SUDO_USER": "gct-anna"}

    def attempt(word, ok=True):
        return run(TRY, word, ok=ok, env=as_anna)

    def restart(start=True):
        systemctl("stop", "gc-counter")
        cut_power()
        assert f"/dev/tpmrm{power_on()}" == device
        (NOTES / "boot").write_text("another start of the computer")
        if start:
            systemctl("start", "gc-counter")

    run(TRY, "begin", ok=False, env={k: v for k, v in as_anna.items() if k != "SUDO_UID"})
    for word in ("finish", "cancel", "nonsense"):
        attempt(word, ok=False)
    assert traces() == clean
    said = attempt("begin")
    print(said)
    assert "WRONG" not in said and "LOOK" not in said and name not in said, said
    assert "under way" in attempt("begin", ok=False)
    assert "Restart the computer" in attempt("finish", ok=False)
    assert systemctl("is-active", "gc-counter") == "active"
    restart()
    said = attempt("finish")
    print(said)
    assert said.count("  ok: ") == 11 and "WRONG" not in said and "LOOK" not in said, said
    assert traces() == clean, (traces()[0], traces()[2])
    assert (kit / "report.txt").stat().st_uid == anna.pw_uid

    step("a try that goes wrong is noticed, and leaves nothing")
    attempt("begin")
    restart(start=False)
    assert "did not start by itself" in attempt("finish", ok=False)
    assert traces() == clean, (traces()[0], traces()[2])
    attempt("begin")
    run("tpm2_nvdefine", "-T", f"device:{device}", "-s", "8", "0x1500099")
    restart()
    assert "something else in the TPM changed" in attempt("finish", ok=False)
    run("tpm2_nvundefine", "-T", f"device:{device}", "0x1500099")
    assert traces() == clean, (traces()[0], traces()[2])
    run("gpasswd", "-a", "gct-other", group)
    assert "could delete the counter: gct-other" in attempt("begin", ok=False)
    run("gpasswd", "-d", "gct-other", group)
    assert traces() == clean, (traces()[0], traces()[2])
    # It does not touch a service that was here before.
    setup("install", PROGRAM, device, "gct-anna")
    here_before = traces()
    assert "here already" in attempt("begin", ok=False)
    attempt("cancel", ok=False)
    assert traces() == here_before
    setup("remove", "--forget-counter")
    assert traces() == clean

    step("a try that is cut off can be cancelled")

    def cut_off(word, after):
        going = subprocess.Popen([TRY, word], env=as_anna, start_new_session=True,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(after)
        try:
            os.killpg(going.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        going.wait()
        time.sleep(0.3)

    # Two moments that are too short to hit by chance: the program is gone but the
    # counter is not, and the newest files are moved away.
    attempt("begin")
    setup("remove")
    attempt("cancel")
    assert traces() == clean, (traces()[0], traces()[2])
    attempt("begin")
    systemctl("stop", "gc-counter")
    run("mv", STATE / "counter", NOTES / "newest")
    attempt("cancel")
    assert traces() == clean, (traces()[0], traces()[2])
    cancelled = 0
    for turn in range(12):
        cut_off("begin", 0.1 + turn * 0.12)
        if NOTES.exists():
            cancelled += 1
            attempt("cancel")
        assert traces() == clean, (turn, traces()[0], traces()[2])
    for turn in range(10):
        attempt("begin")
        restart()
        cut_off("finish", 0.4 + turn * 0.9)
        if NOTES.exists():
            cancelled += 1
            attempt("cancel")
        assert traces() == clean, (turn, traces()[0], traces()[2])
    print(f"{cancelled} of 22 had to be cancelled")
    print("installation test passed")
except BaseException:
    print(run("journalctl", "-u", "gc-counter", "-n", "40", "--no-pager", ok=None))
    raise
finally:
    if UNIT.exists():
        run("systemctl", "stop", "gc-counter", ok=None)
    if chip:
        chip.kill()
        chip.wait()
