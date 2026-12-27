#!/bin/bash -p
# Explicit, runtime-only sysctl changes. Input files are never executed.

usage() {
    cat <<'HELP'
Usage: bash -p harden.sh [--apply] KEY [KEY ...]
       bash -p harden.sh --rollback [--apply]

Preview is the default. Choose exact keys from this list:
  kernel.randomize_va_space   kernel.dmesg_restrict   kernel.kptr_restrict
  fs.protected_symlinks      fs.protected_hardlinks
  fs.protected_regular       fs.protected_fifos

Only one change set per boot can be active. Read README.md before applying.
HELP
}

die() { printf 'harden: %s\n' "$1" >&2; exit 2; }

# Permit only a named control and values defined by its kernel interface.
# A policy floor of 1 must never downgrade an existing value of 2.
target_for() {
    case "$1:$2" in
        kernel.randomize_va_space:[012]) printf 2 ;;
        kernel.dmesg_restrict:[01]|fs.protected_symlinks:[01]|fs.protected_hardlinks:[01]) printf 1 ;;
        kernel.kptr_restrict:[012]|fs.protected_regular:[012]|fs.protected_fifos:[012])
            if [[ $2 == 2 ]]; then printf 2; else printf 1; fi ;;
        *) return 1 ;;
    esac
}

read_value() {
    local path=$1 value
    [[ -f $path && ! -L $path && -r $path ]] || return 1
    IFS= read -r value < "$path" || return 1
    [[ $value == [012] ]] || return 1
    printf '%s' "$value"
}

open_state() {
    local dir=$1 create=$2
    if [[ $create == yes && ! -e $dir && ! -L $dir ]]; then
        mkdir -m 700 -- "$dir" || die 'Cannot create private state directory.'
    fi
    [[ -d $dir && ! -L $dir && $(stat -c '%u:%a' -- "$dir") == "$EUID:700" ]] ||
        die 'Missing or unsafe state directory.'
    exec 9< "$dir" || die 'Cannot open state directory.'
    flock -n 9 || die 'Another transaction holds the lock.'
}

# Store the complete plan before the first change. A partially written
# transaction can be rolled back, including keys already at their old value.
save_state() {
    local temp digest
    temp=$(mktemp "$state/.pending.XXXXXXXX") || die 'Cannot create journal.'
    printf 'linux-baseline-v1 %s\n' "$boot" > "$temp" || die 'Cannot save boot ID.'
    for key in "${keys[@]}"; do
        printf '%s %s %s\n' "$key" "${before[$key]}" "${after[$key]}" >> "$temp" ||
            die 'Cannot save journal row.'
    done
    digest=$(sha256sum < "$temp") || die 'Cannot verify journal.'
    printf '%s\n' "${digest%% *}" >> "$temp" || die 'Cannot seal journal.'
    mv -T -- "$temp" "$journal" || die 'Cannot publish journal.'
}

load_state() {
    local -a lines
    local digest i value old new
    [[ -f $journal && ! -L $journal && $(stat -c '%u:%a:%h' -- "$journal") == "$EUID:600:1" ]] ||
        die 'Missing or unsafe journal.'
    [[ $(stat -c %s -- "$journal") -lt 1024 ]] || die 'Oversized journal.'
    mapfile -t lines < "$journal"
    (( ${#lines[@]} >= 3 && ${#lines[@]} <= 9 )) || die 'Invalid journal length.'
    [[ ${lines[0]} == "linux-baseline-v1 $boot" ]] || die 'Journal belongs to a different boot or version.'
    digest=$(head -n -1 -- "$journal" | sha256sum) || die 'Cannot verify journal.'
    [[ ${lines[${#lines[@]}-1]} == "${digest%% *}" ]] || die 'Damaged journal.'
    for ((i=1; i < ${#lines[@]}-1; i++)); do
        [[ ${lines[i]} =~ ^([a-z._]+)\ ([012])\ ([012])$ ]] || die 'Malformed journal row.'
        key=${BASH_REMATCH[1]}
        old=${BASH_REMATCH[2]}
        new=${BASH_REMATCH[3]}
        value=$(target_for "$key" "$old") || die 'Unknown journal key or value.'
        [[ $value == "$new" && $old != "$new" && ! ${before[$key]+set} ]] ||
            die 'Inconsistent journal.'
        keys+=("$key")
        before[$key]=$old
        after[$key]=$new
    done
}

# The CLI binds these directories to fixed Linux locations. Offline tests
# exercise the same logic with ordinary files in a private temporary tree.
transaction() (
    set -euo pipefail
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
    shopt -u nocasematch
    umask 077
    local sys=$1 state=$2 mode=$3 commit=$4
    shift 4
    local journal=$state/active boot key path current wanted start dest create=no
    local -a keys=()
    local -A before=() after=() seen=()
    if [[ $commit == yes || $mode == rollback ]]; then
        IFS= read -r boot < "$sys/kernel/random/boot_id" || die 'Boot ID unavailable.'
        [[ $boot =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
            die 'Invalid boot ID.'
        if [[ $mode == harden ]]; then create=yes; fi
        open_state "$state" "$create"
    fi
    if [[ $mode == harden ]]; then
        if [[ $commit == yes && ( -e $journal || -L $journal ) ]]; then
            die 'Active journal exists. Review --rollback first.'
        fi
        for key in "$@"; do
            target_for "$key" 0 >/dev/null || die 'Unknown control. See --help.'
            [[ ! ${seen[$key]+set} ]] || die 'Duplicate control.'
            seen[$key]=1
            path=$sys/${key//.//}
            current=$(read_value "$path") || die "Cannot read $key."
            wanted=$(target_for "$key" "$current") || die "Unknown value for $key."
            if [[ $current == "$wanted" ]]; then
                printf 'KEEP     %s = %s\n' "$key" "$current"
                continue
            fi
            before[$key]=$current
            after[$key]=$wanted
            keys+=("$key")
        done
    else
        load_state
    fi
    if (( ${#keys[@]} == 0 )); then printf 'No changes needed.\n'; exit 0; fi

    # Validate the entire batch before performing any write.
    for key in "${keys[@]}"; do
        path=$sys/${key//.//}
        current=$(read_value "$path") || die "Cannot read $key."
        if [[ $mode == rollback ]]; then
            start=${after[$key]}
            dest=${before[$key]}
            [[ $current == "$start" || $current == "$dest" ]] || die "Drift on $key. No writes attempted."
        else
            start=${before[$key]}
            dest=${after[$key]}
            [[ $current == "$start" ]] || die "Drift on $key. No writes attempted."
        fi
        if [[ $commit == yes && $current != "$dest" && ! -w $path ]]; then die "Cannot write $key."; fi
        printf '%-8s %s  %s -> %s\n' "${mode^^}" "$key" "$current" "$dest"
    done
    if [[ $commit != yes ]]; then printf 'Preview only. No settings changed.\n'; exit 0; fi
    if [[ $mode == harden ]]; then save_state; fi
    for key in "${keys[@]}"; do
        path=$sys/${key//.//}
        start=${before[$key]}
        dest=${after[$key]}
        if [[ $mode == rollback ]]; then start=${after[$key]}; dest=${before[$key]}; fi
        current=$(read_value "$path") || die "Cannot recheck $key. Journal retained."
        if [[ $mode == rollback && $current == "$dest" ]]; then continue; fi
        [[ $current == "$start" ]] || die "Drift on $key. Journal retained."
        printf '%s\n' "$dest" > "$path" || die "Write failed for $key. Journal retained."
        [[ $(read_value "$path") == "$dest" ]] || die "Verification failed for $key. Journal retained."
        printf 'VERIFIED %s = %s\n' "$key" "$dest"
    done
    # Recheck earlier writes before retiring the rollback record.
    for key in "${keys[@]}"; do
        dest=${after[$key]}
        if [[ $mode == rollback ]]; then dest=${before[$key]}; fi
        [[ $(read_value "$sys/${key//.//}") == "$dest" ]] ||
            die "Final verification failed for $key. Journal retained."
    done
    if [[ $mode == rollback ]]; then
        rm -- "$journal" || die 'Rollback completed but journal could not be retired.'
    else
        printf 'Runtime change set saved. Use --rollback to inspect the reversal.\n'
    fi
)

main() {
    local mode=harden commit=no arg
    local -a selected=()
    for arg in "$@"; do
        case $arg in
            --help|-h) usage; return 0 ;;
            --apply) [[ $commit == no ]] || die 'Repeated --apply.'; commit=yes ;;
            --rollback) [[ $mode == harden ]] || die 'Repeated --rollback.'; mode=rollback ;;
            *) target_for "$arg" 0 >/dev/null || die 'Unknown control or argument. See --help.'
               selected+=("$arg") ;;
        esac
    done
    if [[ $mode == harden ]]; then
        (( ${#selected[@]} )) || die 'Select at least one control. See --help.'
    else
        (( ${#selected[@]} == 0 )) || die 'Rollback uses the complete journal.'
    fi
    if [[ $commit == yes || $mode == rollback ]]; then
        (( EUID == 0 )) || die 'Apply and journal access require root.'
    fi
    transaction /proc/sys /run/linux-baseline "$mode" "$commit" "${selected[@]}"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
