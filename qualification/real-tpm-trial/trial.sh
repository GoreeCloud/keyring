#!/bin/sh
# One short trial of the counter on this computer's real TPM, with made-up data.
#
#   sudo ./trial.sh begin     about 13 small writes; then restart the computer
#   sudo ./trial.sh finish    4 more, then everything is taken away again
#   sudo ./trial.sh cancel    take everything away now
#
# Root is only needed to join the group that may use the TPM. The script gives it
# up at once and runs as the user who called sudo.
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
here=$(cd "$(dirname "$0")" && pwd)
device=/dev/tpmrm0
number=0x1804743

if [ "$(id -u)" -eq 0 ]; then
    # Called by root itself, it would come back here as root, without this.
    if [ -z "${SUDO_UID:-}" ]; then
        echo "Run this with sudo, from your own account." >&2
        exit 1
    fi
    group=$(stat -c %G "$device")
    [ "$group" != root ] || { echo "$device has no group of its own." >&2; exit 1; }
    # shellcheck disable=SC2153 # sudo sets both
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --groups="$group" --no-new-privs \
        --inh-caps=-all --bounding-set=-all --reset-env "$here/trial.sh" "$@"
fi

data=$here/data
export TPM2TOOLS_TCTI="device:$device" TSS2_LOG=all+none
boot=$(cat /proc/sys/kernel/random/boot_id)

# What others keep in the TPM: what each value and key is, not what is in it.
# Fails if any part of it cannot be read.
inventory() {
    list=$(tpm2_nvreadpublic) || return 1
    echo "$list" | awk -v ours="$number:" '/^[^ ]/ { skip = ($1 == ours) } NF && !skip'
    keys=$(tpm2_getcap handles-persistent) || return 1
    for key in $(echo "$keys" | sed 's/^- //'); do
        echo "$key"
        tpm2_readpublic -c "$key" || return 1
    done
    state=$(tpm2_getcap properties-variable) || return 1
    echo "$state" | grep -E 'AuthSet|inLockout|LOCKOUT_COUNTER'
}

same() { # <before> <after> <what was in between>
    if cmp -s "$data/$1" "$data/$2"; then
        echo "  ok: everything else in the TPM is unchanged ($3)"
    else
        echo "  LOOK AT THIS: something else in the TPM changed ($3)"
        diff "$data/$1" "$data/$2" || true
        return 1
    fi
}

program() {
    "$here/real-tpm-trial" "$1" "$data" "$device"
}

take_away() {
    echo "Taking the counter away again."
    if program cancel; then
        if [ -e "$data/before" ]; then
            inventory > "$data/after" || true
            same before after "since the beginning" || true
        fi
        rm -rf "$data"
        echo "Cancelled. Nothing is left."
    else
        echo "It could not be removed. Do not delete $data, and tell your assistant."
        return 1
    fi
}

begin() {
    [ ! -e "$data" ] || { echo "A trial is under way already. Use finish or cancel."; return 1; }
    mkdir "$data" || return 1
    if ! inventory > "$data/before"; then
        rm -rf "$data"
        echo "The TPM cannot be read completely, so nothing was done."
        return 1
    fi
    echo "Before: $(tpm2_getcap handles-nv-index | grep -c .) values and $(tpm2_getcap handles-persistent | grep -c .) keys of others."
    if program begin && inventory > "$data/made" && same before made "while the counter was made"; then
        echo "$boot" > "$data/boot"
        echo "The first half is done. Restart the computer when it suits you, and then run:"
        echo "  sudo $here/trial.sh finish"
        return
    fi
    take_away || true
    return 1
}

finish() {
    [ -e "$data/boot" ] || { echo "Nothing to finish. Start with begin."; return 1; }
    if [ "$(cat "$data/boot")" = "$boot" ]; then
        echo "Restart the computer first. That is what the second half is about."
        return 1
    fi
    if ! inventory > "$data/restarted"; then
        echo "The TPM cannot be read. Try again, or use cancel."
        return 1
    fi
    # The computer's own firmware may change its values when it starts.
    same before restarted "across the restart" || true
    if ! program finish; then
        take_away || true
        return 1
    fi
    inventory > "$data/end" || true
    clean=yes
    same restarted end "during the second half" || clean=no
    same before end "since the beginning" || true
    rm -rf "$data"
    echo "Done. The counter is gone, and nothing of the trial is left in the TPM."
    [ "$clean" = yes ]
}

work() {
    date
    case ${1:-} in
        begin) begin ;;
        finish) finish ;;
        cancel) take_away ;;
        *) echo "Usage: sudo $here/trial.sh begin | finish | cancel"; return 1 ;;
    esac
}

# Keep what was said, for later. It contains no secrets.
{ work "$@" && echo "RESULT: good" || echo "RESULT: stopped"; } 2>&1 | tee -a "$here/report.txt"
tail -n 1 "$here/report.txt" | grep -q good
