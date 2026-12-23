#!/bin/sh
# Try the installed service once on this computer's TPM, with made-up data, and
# take everything away again. Only with the approval of the computer's owner.
#
#   sudo ./try.sh begin     install it and save a few times; then restart
#   sudo ./try.sh finish    check it, let it crash, and take everything away
#   sudo ./try.sh cancel    take everything away now
#
# Next to this script: the installer, and the two built programs
# tpm-counter-service and counter-service.
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
here=$(cd "$(dirname "$0")" && pwd)
device=/dev/tpmrm0
number=0x1804743
service=gc-counter
state=/var/lib/$service
data=/var/lib/$service-try
program=$here/tpm-counter-service
export TPM2TOOLS_TCTI="device:$device" TSS2_LOG=all+none
boot=$(cat /proc/sys/kernel/random/boot_id)

if [ "$(id -u)" -ne 0 ] || [ "${SUDO_UID:-0}" -eq 0 ]; then
    echo "Run this with sudo, from your own account." >&2
    exit 1
fi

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
    more=$(tpm2_getcap properties-variable) || return 1
    echo "$more" | grep -E 'AuthSet|inLockout|LOCKOUT_COUNTER'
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

# What the service leaves on the computer, one line for each thing.
traces() {
    for path in "$state" "/usr/local/lib/$service" "/etc/$service.conf" \
        "/etc/systemd/system/$service.service" "/run/$service"; do
        [ ! -e "$path" ] || echo "$path"
    done
    ! id -u $service > /dev/null 2>&1 || echo "the user $service"
    values=$(tpm2_getcap handles-nv-index) || { echo "unknown: the TPM does not answer"; return; }
    ! echo "$values" | grep -qix -- "- $number" || echo "a counter in the TPM"
}

ask() { # <user number> <group number> <question>...
    user=$1 group=$2
    shift 2
    (cd / && setpriv --reuid="$user" --regid="$group" --clear-groups --no-new-privs --reset-env \
        "$data/ask" ask "/run/$service" "$(id -u $service)" "$@")
}

expect() { # <how the answer begins> <what that shows> <user> <group> <question>...
    wanted=$1 shows=$2
    shift 2
    said=$(ask "$@" 2>&1) || true
    case $said in
        "$wanted"*) echo "  ok: $shows" ;;
        *) echo "  WRONG: $shows. The answer was: $said"; return 1 ;;
    esac
}

mine() { # <how the answer begins> <what that shows> <question>...
    wanted=$1 shows=$2
    shift 2
    expect "$wanted" "$shows" "$SUDO_UID" "$SUDO_GID" "$@"
}

at() { # <generation>
    echo "Current(Mark { generation: $1,"
}

install_it() {
    "$here/setup.sh" install --real-tpm "$(cat "$data/name")" "$program" "$device" "$SUDO_USER"
}

# Fails if anything of the service is left. If others changed something in the
# TPM meanwhile, only "unchanged" says so.
unchanged=yes
take_away() {
    echo "Taking everything away again."
    if [ -e "$data/newest" ]; then
        systemctl stop $service || true
        rm -rf "$state/counter"
        mv "$data/newest" "$state/counter"
    fi
    if ! "$here/setup.sh" remove --forget-counter; then
        # An installation that was cut off has no program to clear the TPM with.
        if "$here/setup.sh" remove && install_it; then
            "$here/setup.sh" remove --forget-counter || true
        fi
    fi
    left=$(traces)
    if [ -n "$left" ]; then
        echo "WRONG: this is left:"
        echo "$left"
        echo "Do not delete anything by hand. Tell your assistant."
        return 1
    fi
    echo "  ok: nothing of the service is left, on the computer or in the TPM"
    inventory > "$data/end" || { echo "  WRONG: the TPM cannot be read"; return 1; }
    same before end "since the beginning" || unchanged=no
}

begin() {
    [ ! -e "$data" ] || { echo "A try is under way already. Use finish or cancel."; return 1; }
    there=$(traces)
    if [ -n "$there" ]; then
        echo "Nothing was done, because this is here already:"
        echo "$there"
        return 1
    fi
    mkdir -m 0711 "$data" || return 1
    if ! inventory > "$data/before.part" || ! "$program" name "$device" > "$data/name"; then
        rm -rf "$data"
        echo "The TPM cannot be read completely, so nothing was done."
        return 1
    fi
    mv "$data/before.part" "$data/before"
    echo "Before: $(tpm2_getcap handles-nv-index | grep -c .) values and $(tpm2_getcap handles-persistent | grep -c .) keys of others."
    if install -m 0755 "$here/counter-service" "$data/ask" && install_it && first_saves; then
        echo "$boot" > "$data/boot"
        echo "The first half is done. Restart the computer when it suits you, and then run:"
        echo "  sudo $here/try.sh finish"
        return
    fi
    if take_away; then rm -rf "$data"; fi
    return 1
}

first_saves() {
    mine Done "a store is registered" register 1 1 || return 1
    from=$(date +%s%N)
    mine Done "a save is counted" advance 1 1 1 2 || return 1
    echo "      It took $((($(date +%s%N) - from) / 1000000)) ms, with starting the asking program."
    mine Done "another one" advance 1 2 2 3 || return 1
    mine "$(at 3)" "the count is right" read 1 || return 1
    expect Unclear "root is refused, because it was not named" 0 0 read 1 || return 1
    expect Unclear "another user is refused" "$(id -u nobody)" "$(id -g nobody)" read 1 || return 1
    inventory > "$data/made" || return 1
    same before made "while the counter was made"
}

crash() {
    old=$(systemctl show $service --value -p MainPID)
    systemctl kill --signal=KILL $service || return 1
    for _ in $(seq 100); do
        sleep 0.2
        if [ "$(systemctl is-active $service)" = active ] &&
            [ "$(systemctl show $service --value -p MainPID)" != "$old" ]; then
            echo "  ok: it started again by itself after a crash"
            return
        fi
    done
    echo "  WRONG: it did not start again after a crash"
    return 1
}

older_files() {
    systemctl stop $service && cp -a "$state/counter" "$data/older" && systemctl start $service || return 1
    mine Done "one more save" advance 1 3 3 4 || return 1
    systemctl stop $service && mv "$state/counter" "$data/newest" || return 1
    cp -a "$data/older" "$state/counter" || return 1
    refused=yes
    ! systemctl start $service 2> /dev/null || refused=no
    systemctl stop $service || true
    rm -rf "$state/counter"
    mv "$data/newest" "$state/counter" || return 1
    systemctl reset-failed $service 2> /dev/null || true
    [ $refused = yes ] || { echo "  WRONG: it accepted older files"; return 1; }
    echo "  ok: it does not start with older files"
    systemctl start $service || return 1
    mine "$(at 4)" "and goes on with the newest ones" read 1
}

checks() {
    if [ "$(systemctl is-active $service)" != active ]; then
        echo "  WRONG: the service did not start by itself. It said:"
        journalctl -u $service -b -n 20 --no-pager -o cat
        return 1
    fi
    echo "  ok: the service started by itself"
    mine "$(at 3)" "the count survived the restart" read 1 || return 1
    mine Conflict "a save on top of an older one is refused" advance 1 2 2 3 || return 1
    crash || return 1
    mine "$(at 3)" "the count survived the crash" read 1 || return 1
    older_files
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
    good=yes
    same before restarted "across the restart" || good=no
    checks || good=no
    take_away || return 1
    rm -rf "$data"
    [ "$good$unchanged" = yesyes ]
}

cancel() {
    [ -e "$data" ] || { echo "There is nothing to cancel."; return 1; }
    if [ ! -e "$data/before" ]; then
        # It was cut off before anything was installed.
        rm -rf "$data"
        echo "Cancelled. Nothing had been changed."
        return
    fi
    take_away || return 1
    rm -rf "$data"
    echo "Cancelled."
    [ $unchanged = yes ]
}

work() {
    date
    case ${1:-} in
        begin | finish | cancel) "$1" ;;
        *) echo "Usage: sudo $here/try.sh begin | finish | cancel"; return 1 ;;
    esac
}

# Keep what was said, as the user and not as root. It contains no secrets, and
# not the TPM's name.
{ work "$@" && echo "RESULT: good" || echo "RESULT: stopped"; } 2>&1 |
    setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups tee -a "$here/report.txt"
tail -n 1 "$here/report.txt" | grep -q good
