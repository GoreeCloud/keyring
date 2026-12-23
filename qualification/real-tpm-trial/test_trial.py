"""Tries trial.sh with a simulated TPM on a machine that is thrown away afterwards.

Usage: GC_THROWAWAY_MACHINE=yes test_trial.py <real-tpm-trial program>

Needs root, swtpm, tpm2-tools and the kernel module tpm_vtpm_proxy. The simulated
TPM must become /dev/tpmrm0, so the machine must not have another one.
"""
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
assert not pathlib.Path("/dev/tpmrm0").exists(), "this machine has a TPM"
DEVICE, OURS = "/dev/tpmrm0", "0x1804743"
TOOLS = {**os.environ, "TPM2TOOLS_TCTI": f"device:{DEVICE}", "TSS2_LOG": "all+none"}

subprocess.run(["useradd", "--no-create-home", "gct-trial"], check=True)
user = pwd.getpwnam("gct-trial")
scratch = pathlib.Path(tempfile.mkdtemp(prefix="trial-test-"))
scratch.chmod(0o755)
home = scratch / "home"
home.mkdir()
for source in (pathlib.Path(__file__).resolve().parent / "trial.sh", pathlib.Path(sys.argv[1])):
    shutil.copy(source, home)
for path in (home, *home.iterdir()):
    os.chown(path, user.pw_uid, user.pw_gid)
    path.chmod(0o755)
data, chip_folder = home / "data", scratch / "chip"
chip_folder.mkdir()
chip = None


def power_on():
    global chip
    log = scratch / "chip.log"
    with log.open("w") as out:
        chip = subprocess.Popen(["swtpm", "chardev", "--tpm2", "--vtpm-proxy", "--tpmstate",
                                 f"dir={chip_folder}"], stdout=out, stderr=out)
    made = pathlib.Path(DEVICE)
    for _ in range(300):
        if made.exists() and made.stat().st_gid != 0:
            return
        assert chip.poll() is None, log.read_text()
        time.sleep(0.02)
    raise AssertionError("no simulated TPM")


def restart():
    """The power goes, and the computer believes that it has started again."""
    chip.kill()
    chip.wait()
    while pathlib.Path(DEVICE).exists():
        time.sleep(0.02)
    power_on()
    (data / "boot").write_text("another start\n")


def tool(*words, ok=True, **options):
    done = subprocess.run(words, env=TOOLS, capture_output=True, text=True, **options)
    assert (done.returncode == 0) == ok, (words, done.stderr)
    return done.stdout


def everything():
    """All that others have in the TPM, contents included."""
    found = tool("tpm2_nvreadpublic") + tool("tpm2_getcap", "handles-nv-index")
    for number in STRANGERS:
        found += tool("tpm2_nvread", "-P", "x", number)
    return found + tool("tpm2_getcap", "handles-persistent") + tool("tpm2_readpublic", "-c", "0x81000001")


def start(*words, uid=user.pw_uid):
    env = {"PATH": os.environ["PATH"], "SUDO_UID": str(uid), "SUDO_GID": str(user.pw_gid)}
    if uid is None:
        env = {"PATH": os.environ["PATH"]}
    return subprocess.Popen([home / "trial.sh", *words], env=env, text=True, start_new_session=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def trial(*words, ok=True, says="", **options):
    done = start(*words, **options)
    said = done.communicate(timeout=120)[0]
    assert (done.returncode == 0) == ok and says in said, (words, done.returncode, said)
    return said


def ours_is_there():
    return OURS in tool("tpm2_getcap", "handles-nv-index")


STRANGERS = ("0x1410001", "0x1880001")
try:
    power_on()
    # As on a computer that somebody has used before.
    for number in STRANGERS:
        tool("tpm2_nvdefine", "-C", "o", "-s", "8", "-a", "authread|authwrite|no_da", "-p", "x", number)
        tool("tpm2_nvwrite", "-P", "x", "-i", "-", number, input=number[-8:])
    tool("tpm2_createprimary", "-C", "o", "-c", str(scratch / "key"))
    tool("tpm2_evictcontrol", "-C", "o", "-c", str(scratch / "key"), "0x81000001")
    tool("tpm2_changeauth", "-c", "l", "forgotten")
    before = everything()

    trial("begin", uid=None, ok=False, says="with sudo")
    trial("begin", uid=0, ok=False, says="with sudo")
    trial(ok=False, says="Usage")
    trial("finish", ok=False, says="Start with begin")
    trial("cancel", says="nothing had been made")
    assert everything() == before and not data.exists()
    print("refused: root itself, no task, and the end before the beginning")

    said = trial("begin", says="Restart the computer")
    print(said)
    assert ours_is_there()
    secret = (data / "counter/secret").read_bytes()
    assert all(path.stat().st_uid == user.pw_uid for path in data.rglob("*")), "it kept root"
    trial("begin", ok=False, says="under way")
    trial("finish", ok=False, says="Restart the computer first")
    restart()
    said = trial("finish", says="17 writes in all")
    print(said)
    assert "LOOK" not in said and said.count("unchanged") == 3, said
    assert everything() == before and not data.exists()
    report = (home / "report.txt").read_text()
    assert secret.hex() not in report and "RESULT: good" in report

    trial("begin")
    trial("cancel", says="Nothing is left")
    assert everything() == before and not data.exists()
    trial("begin")
    shutil.rmtree(data / "counter")
    trial("cancel", says="Nothing is left")
    assert everything() == before and not data.exists()
    trial("begin")
    (data / "counter/secret").write_bytes(bytes(32))
    restart()
    trial("finish", ok=False, says="Nothing is left")
    assert everything() == before and not data.exists()
    print("cancelled: at once, without its files, and after damage")

    halves = 0
    for turn in range(14):
        going = start("begin")
        time.sleep(0.05 + turn * 0.06)
        os.killpg(going.pid, signal.SIGKILL)
        going.wait()
        halves += ours_is_there()
        trial("cancel")
        assert everything() == before and not data.exists(), turn
    print(f"cut off 14 times, {halves} of them with the counter already in the TPM")
    assert halves

    tool("tpm2_nvdefine", "-C", "o", "-s", "32", "-a", "authread|authwrite|no_da", "-p", "x", OURS)
    occupied = everything()
    trial("begin", ok=False, says="NOT AS EXPECTED: the number is free")
    trial("cancel")
    assert everything() == occupied, "somebody else's value must stay"
    tool("tpm2_nvundefine", "-C", "o", OURS)
    print("refused: the number belongs to somebody else")

    trial("begin")
    restart()
    tool("tpm2_nvundefine", "-C", "o", STRANGERS[1])
    said = trial("finish", says="LOOK AT THIS")
    assert re.search(r"LOOK AT THIS.*across the restart", said) and not data.exists(), said
    print("a change by somebody else is pointed out")

    chip.kill()
    chip.wait()
    trial("begin", ok=False)
    assert not data.exists()
    print("trial test passed")
finally:
    if chip:
        chip.kill()
        chip.wait()
