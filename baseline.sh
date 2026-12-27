#!/usr/bin/env bash
# Linux Baseline | read-only kernel review and optional OpenSSH evidence
set -euo pipefail
export LC_ALL=C
shopt -u nocasematch

usage() {
    cat <<'HELP'
Usage: bash baseline.sh [--snapshot FILE] [--sshd FILE] [--json]
       bash baseline.sh --capture
       bash baseline.sh --help | --version

  --snapshot FILE   Read sysctl key = value pairs instead of /proc/sys
  --sshd FILE       Also review effective settings from one sshd -T dump
  --json            Print a versioned JSON report
  --capture         Print only known kernel measurements for offline review

Exit: 0 all selected checks pass, 1 policy mismatch, 2 invalid invocation
or input file, 3 incomplete evidence without a known mismatch.
HELP
}

error() { printf 'linux-baseline: %s\n' "$1" >&2; exit 2; }

(( BASH_VERSINFO[0] >= 4 )) || error 'Bash 4 or newer is required.'
source_type=runtime
ssh_file=''
snapshot=''
format=text
while (( $# )); do
    case $1 in
        --help|-h) usage; exit 0 ;;
        --version) printf 'linux-baseline 1.0.0\n'; exit 0 ;;
        --json|--capture)
            [[ $format == text ]] || error 'Select one output format.'
            format=${1#--}
            ;;
        --snapshot|--sshd)
            [[ -n ${2-} && $2 != --* ]] || error "Expected a file after $1."
            if [[ $1 == --snapshot ]]; then
                [[ -z $snapshot ]] || error 'Duplicate --snapshot.'
                snapshot=$2
                source_type=snapshot
            else
                [[ -z $ssh_file ]] || error 'Duplicate --sshd.'
                ssh_file=$2
            fi
            shift
            ;;
        *) error 'Unknown argument. Try --help.' ;;
    esac
    shift
done
if [[ $format == capture && ( -n $ssh_file || -n $snapshot ) ]]; then
    error '--capture must be used alone.'
fi

# The only indices used below come from these fixed lists.
kernel_keys=(kernel.randomize_va_space kernel.dmesg_restrict kernel.kptr_restrict
             fs.protected_symlinks fs.protected_hardlinks fs.protected_regular fs.protected_fifos)
ssh_keys=(permitrootlogin permitemptypasswords passwordauthentication)
declare -A evidence=()

load_file() {
    local file=$1 kind=$2 data line name value key
    local -a keys
    local divider
    if [[ $kind == kernel ]]; then
        keys=("${kernel_keys[@]}")
        divider='[[:blank:]]*=[[:blank:]]*'
    else
        keys=("${ssh_keys[@]}")
        divider='[[:blank:]]+'
    fi
    [[ -f $file && -r $file ]] || error "Expected a readable regular file for $kind."
    # Read a bounded buffer. Success means NUL or size limit, EOF is expected.
    if ! { exec 3< "$file"; } 2>/dev/null; then
        error "Could not open $kind evidence."
    fi
    if IFS= read -r -d '' -n 262145 data <&3; then
        error "Binary or oversized $kind evidence (256 KiB maximum)."
    fi
    exec 3<&-
    while IFS= read -r line; do
        line=${line%$'\r'}
        [[ $line =~ ^[[:blank:]]*([[:alnum:]_.]+)(.*)$ ]] || continue
        name=${BASH_REMATCH[1]}
        value=${BASH_REMATCH[2]}
        for key in "${keys[@]}"; do
            [[ $name == "$key" ]] || continue
            if [[ ${evidence[$key]+set} ]]; then
                evidence[$key]=duplicate
            elif [[ $value =~ ^${divider}([a-z0-9-]+)[[:blank:]]*$ ]]; then
                evidence[$key]=${BASH_REMATCH[1]}
            else
                evidence[$key]=malformed
            fi
        done
    done <<< "$data"
}

if [[ -n $snapshot ]]; then
    load_file "$snapshot" kernel
else
    for key in "${kernel_keys[@]}"; do
        path=/proc/sys/${key//.//}
        if { IFS= read -r value < "$path"; } 2>/dev/null; then
            evidence[$key]=$value
        fi
    done
fi
ssh_selected=false
if [[ -n $ssh_file ]]; then
    load_file "$ssh_file" ssh
    ssh_selected=true
fi

passed=0 failed=0 unknown=0
separator=''
check() {
    local key=$1 valid=$2 target=$3 priority=$4 advice=$5
    local value=${evidence[$key]-} state reason='' observed=null
    # Only domain-checked values and static policy strings reach the report.
    if [[ ! $value =~ ^($valid)$ ]]; then
        state=UNKNOWN
        unknown=$((unknown + 1))
        case $value in
            '') reason=unavailable ;;
            duplicate) reason=duplicate ;;
            *) reason=invalid ;;
        esac
        value=$reason
        advice='Collect one current, valid measurement before making changes.'
    else
        observed="\"$value\""
        if [[ $value =~ ^($target)$ ]]; then
            state=PASS
            passed=$((passed + 1))
            advice=''
        else
            state=FAIL
            failed=$((failed + 1))
        fi
    fi
    case $format in
        capture)
            if [[ $state != UNKNOWN ]]; then printf '%s = %s\n' "$key" "$value"; fi
            ;;
        text)
            printf '%-8s %-27s %-21s target %s\n' "$state" "$key" "$value" "$target"
            if [[ -n $advice ]]; then printf '         [%s] %s\n' "$priority" "$advice"; fi
            ;;
        json)
            printf '%s{"key":"%s","status":"%s","priority":"%s","observed":%s,' \
                "$separator" "$key" "$state" "$priority" "$observed"
            printf '"expected":"%s","reason":"%s","advice":"%s"}' "$target" "$reason" "$advice"
            separator=,
            ;;
    esac
}

case $format in
    text) printf 'LINUX BASELINE   /   kernel: %s   /   SSH selected: %s\n\n' "$source_type" "$ssh_selected" ;;
    json) printf '{"schema":1,"kernel_source":"%s","ssh_selected":%s,"checks":[' "$source_type" "$ssh_selected" ;;
esac
check kernel.randomize_va_space '0|1|2' 2 high 'Test full address randomization with legacy applications.'
check kernel.dmesg_restrict '0|1' 1 medium 'Restrict kernel log access after checking monitoring permissions.'
check kernel.kptr_restrict '0|1|2' '1|2' medium 'Restrict kernel pointer output and test diagnostic tools.'
check fs.protected_symlinks '0|1' 1 medium 'Enable sticky-directory symlink protection and test shared workspaces.'
check fs.protected_hardlinks '0|1' 1 medium 'Restrict hard links and verify deployment and backup workflows.'
check fs.protected_regular '0|1|2' '1|2' medium 'Restrict file creation over existing files in shared sticky directories.'
check fs.protected_fifos '0|1|2' '1|2' medium 'Restrict file creation over FIFOs in shared sticky directories.'
if [[ $ssh_selected == true ]]; then
    check permitrootlogin 'yes|no|prohibit-password|without-password|forced-commands-only' no high \
        'Test a separate administrator account and check backup dependencies before disabling root login.'
    check permitemptypasswords 'yes|no' no high 'Set PermitEmptyPasswords to no and verify the effective configuration.'
    check passwordauthentication 'yes|no' no medium \
        'Verify another login path and recovery access before disabling SSH password authentication.'
fi
case $format in
    capture)
        if (( unknown )); then printf 'Incomplete capture. Missing %d checks.\n' "$unknown" >&2; exit 3; fi
        exit 0 ;;
    text) printf '\n%d pass   /   %d fail   /   %d unknown\n' "$passed" "$failed" "$unknown" ;;
    json) printf '],"summary":{"pass":%d,"fail":%d,"unknown":%d}}\n' "$passed" "$failed" "$unknown" ;;
esac
if (( failed )); then exit 1; fi
if (( unknown )); then exit 3; fi
exit 0
