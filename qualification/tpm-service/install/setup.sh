#!/bin/sh
# Install, update or remove the counter service. TEST ONLY, for made-up data.
# It uses a simulated TPM, or the one real TPM that its owner has named. Without
# one of these it changes nothing.
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin

NAME=gc-counter
DIR=/usr/local/lib/$NAME
PROGRAM=$DIR/$NAME
UNIT=/etc/systemd/system/$NAME.service
CONF=/etc/$NAME.conf
STATE=/var/lib/$NAME
# The least that a TPM must survive. See the TPM counter's page.
WARN=2500
STOP=3125

fail() {
    echo "$*" >&2
    exit 1
}

usage() {
    fail "Usage, as root:
  setup.sh name <program> <TPM device>   says what the TPM is called
  setup.sh install [--real-tpm <name>] <program> <TPM device> <user>...
  setup.sh update <program>
  setup.sh remove                    keeps the counter for a later installation
  setup.sh remove --forget-counter   deletes it for good. What relies on it can
                                     then only be opened after a recovery
  setup.sh discard-lost-counter [--real-tpm <name>] <program> <TPM device>
                                     clears the TPM of a counter whose files are
                                     gone for good. Read RECOVERY.md first"
}

# Run the program as the service's user, with nothing but access to the TPM.
as_service() {
    (cd / && setpriv --reuid=$NAME --regid=$NAME --groups="$group" --no-new-privs \
        --inh-caps=-all --bounding-set=-all --reset-env \
        env TSS2_LOG=all+none "$PROGRAM" ${name:+--real-tpm "$name"} "$@")
}

check_tpm() { # <program> <TPM device>
    "$1" ${name:+--real-tpm "$name"} check "$2"
}

put() { # <mode> <from> <to>: all or nothing, also when the power fails
    install -m "$1" "$2" "$3.next"
    sync "$3.next"
    mv -f "$3.next" "$3"
}

put_unit() {
    made=$(mktemp)
    sed -e "s|@TPM@|$tpm|g" -e "s|@DEVICE@|${tpm#/dev/}|g" -e "s|@GROUP@|$group|g" "$here/$NAME.service" > "$made"
    put 0644 "$made" "$UNIT"
    rm -f "$made"
    systemctl daemon-reload
}

find_group() {
    group=$(stat -c %G "$tpm")
    case $group in
        root | UNKNOWN) fail "The TPM device $tpm needs a group of its own. Install tpm-udev." ;;
    esac
}

take_away() {
    if [ -e "$UNIT" ]; then
        systemctl disable --now --quiet $NAME || true
    fi
    rm -rf "$UNIT" "$UNIT.next" "$UNIT.previous" "$CONF" "$CONF.next" "$DIR"
    systemctl daemon-reload
    systemctl reset-failed $NAME 2> /dev/null || true
}

forget() {
    as_service forget "$STATE" "$tpm" || return 1
    rm -rf "$STATE"
}

drop_account() {
    if id -u $NAME > /dev/null 2>&1; then
        userdel $NAME
    fi
}

# Undo an installation that failed. A counter that was there before is kept.
undo() {
    code=$?
    trap - EXIT
    [ $code -ne 0 ] || exit 0
    echo "The installation failed and is being undone." >&2
    systemctl stop $NAME 2> /dev/null || true
    if [ "$new_counter" = yes ]; then
        if [ ! -e "$STATE/counter" ] || forget; then
            rm -rf "$STATE"
        else
            echo "$STATE was kept, because the TPM did not remove the counter." >&2
        fi
    fi
    take_away
    [ -e "$STATE" ] || drop_account
    exit $code
}

install_service() {
    [ $# -ge 3 ] || usage
    program=$1 tpm=$2
    shift 2
    if [ -e "$UNIT" ] || [ -e "$DIR" ]; then
        fail "It is installed already, at least in part. Use update or remove."
    fi
    numbers=
    for user in "$@"; do
        number=$(id -u -- "$user") || exit 1
        numbers="$numbers${numbers:+ }$number"
    done
    check_tpm "$program" "$tpm"
    find_group
    # Whoever may use the TPM can delete the counter from it, or anything else.
    members=$(getent group "$group" | cut -d: -f4)
    [ -z "$members" ] || fail "These accounts can use the TPM, and so could delete the counter: $members.
Take each of them out of the group first: gpasswd -d <account> $group"

    new_counter=yes
    [ ! -e "$STATE/counter" ] || new_counter=no
    trap undo EXIT
    trap 'exit 130' INT TERM HUP
    if ! id -u $NAME > /dev/null 2>&1; then
        useradd --system --user-group --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin --comment "GoreeCloud counter (test)" $NAME
    fi
    install -d -m 0755 "$DIR"
    put 0755 "$program" "$PROGRAM"
    install -d -m 0700 -o $NAME -g $NAME "$STATE"
    as_service set-up "$STATE" "$tpm" $WARN $STOP
    made=$(mktemp)
    cat > "$made" << END
# Settings of the counter service. After a change: systemctl restart $NAME
# The numbers of the users that may ask.
GC_ALLOWED="$numbers"
# TPM writes: when to warn, and when to refuse more.
GC_WARN=$WARN
GC_STOP=$STOP
# Set by setup.sh, also in the service file. Do not change it here alone.
GC_TPM=$tpm
# Empty for a simulated TPM. A real one is only used while it has this name.
GC_NAMED="${name:+--real-tpm $name}"
END
    put 0644 "$made" "$CONF"
    rm -f "$made"
    put_unit
    systemctl enable --quiet $NAME
    # On its own, because "enable --now" can hide that the start failed.
    systemctl start $NAME
    echo "The counter service runs. Its user number is $(id -u $NAME)."
}

read_settings() {
    [ -e "$CONF" ] || fail "It is not installed completely. Use remove, and then install."
    tpm=$(sed -n 's/^GC_TPM=//p' "$CONF")
    name=$(sed -n 's/^GC_NAMED="--real-tpm \(.*\)"$/\1/p' "$CONF")
}

update_service() {
    [ $# -eq 1 ] || usage
    read_settings
    check_tpm "$1" "$tpm"
    find_group
    # Left by an update that was interrupted: still the last one that worked.
    [ -e "$PROGRAM.previous" ] || put 0755 "$PROGRAM" "$PROGRAM.previous"
    [ -e "$UNIT.previous" ] || put 0644 "$UNIT" "$UNIT.previous"
    systemctl stop $NAME
    put 0755 "$1" "$PROGRAM"
    put_unit
    systemctl reset-failed $NAME 2> /dev/null || true
    if systemctl start $NAME; then
        rm -f "$PROGRAM.previous" "$UNIT.previous"
        echo "Updated."
        return
    fi
    systemctl stop $NAME || true
    mv -f "$PROGRAM.previous" "$PROGRAM"
    mv -f "$UNIT.previous" "$UNIT"
    systemctl daemon-reload
    systemctl reset-failed $NAME 2> /dev/null || true
    systemctl start $NAME || fail "The new version did not start, and neither did the old one."
    fail "The new version did not start. The old one runs again."
}

remove_service() {
    case $#:${1:-} in
        0:)
            take_away
            if [ -e "$STATE" ]; then
                echo "Removed. The counter is kept in $STATE."
            else
                drop_account
                echo "Removed."
            fi
            ;;
        1:--forget-counter)
            if [ -e "$STATE/counter" ]; then
                if [ ! -e "$CONF" ] || [ ! -e "$PROGRAM" ]; then
                    fail "Install it again first. The program is needed to clear the TPM."
                fi
                read_settings
                find_group
                systemctl stop $NAME 2> /dev/null || true
                if ! forget; then
                    systemctl start $NAME || true
                    fail "Nothing was removed."
                fi
            fi
            rm -rf "$STATE"
            take_away
            drop_account
            echo "Removed, with the counter."
            ;;
        *) usage ;;
    esac
}

discard_lost_counter() {
    [ $# -eq 2 ] || usage
    if [ -e "$STATE/counter" ] || [ -e "$UNIT" ]; then
        fail "There is a counter on this machine. Use remove --forget-counter."
    fi
    check_tpm "$1" "$2"
    "$1" ${name:+--real-tpm "$name"} discard-lost "$2"
    echo "The TPM is free for a new counter."
}

[ "$(id -u)" -eq 0 ] || usage
here=$(cd "$(dirname "$0")" && pwd)
exec 9< /etc/systemd/system
flock -n 9 || fail "Another setup is running."
task=${1:-}
[ $# -eq 0 ] || shift
name=
case $task:${1:-} in
    install:--real-tpm | discard-lost-counter:--real-tpm)
        name=${2:-}
        # Nothing else may end up in the settings or on a command line.
        case $name in
            *[!0-9a-z-]* | "") fail "First ask for the TPM's name: setup.sh name <program> <TPM device>" ;;
        esac
        shift 2
        ;;
esac
case $task in
    name)
        [ $# -eq 2 ] || usage
        "$1" name "$2"
        ;;
    install) install_service "$@" ;;
    update) update_service "$@" ;;
    remove) remove_service "$@" ;;
    discard-lost-counter) discard_lost_counter "$@" ;;
    *) usage ;;
esac
