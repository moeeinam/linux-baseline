#!/bin/bash -p
# Exercise the trusted transaction code against ordinary temporary files.
set -euo pipefail
cd -- "$(dirname -- "$0")"
source ./harden.sh
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
sys=$tmp/sys
state=$tmp/state
mkdir -p "$sys/kernel/random" "$sys/fs"
boot=11111111-2222-3333-4444-555555555555
printf '%s\n' "$boot" > "$sys/kernel/random/boot_id"
printf '0\n' > "$sys/kernel/dmesg_restrict"
printf '1\n' > "$sys/kernel/randomize_va_space"
printf '2\n' > "$sys/fs/protected_regular"
printf '0\n' > "$sys/fs/protected_fifos"
controls=(kernel.dmesg_restrict kernel.randomize_va_space fs.protected_regular fs.protected_fifos)

run() { transaction "$sys" "$state" "$@" > "$tmp/log" 2>&1; }
refuse() {
    local code=0
    "$@" > "$tmp/error" 2>&1 || code=$?
    if [[ $code != 2 ]]; then printf 'Expected refusal, got %s\n' "$code" >&2; exit 1; fi
}
values() {
    [[ $(< "$sys/kernel/dmesg_restrict") == "$1" ]]
    [[ $(< "$sys/kernel/randomize_va_space") == "$2" ]]
    [[ $(< "$sys/fs/protected_regular") == 2 ]]
    [[ $(< "$sys/fs/protected_fifos") == "$3" ]]
}

# Parse errors must stop before reaching any system write.
refuse bash -p harden.sh --apply
refuse bash -p harden.sh --apply ../../other
refuse bash -p harden.sh --rollback kernel.dmesg_restrict
run harden no "${controls[@]}"
values 0 1 0
[[ ! -e $state ]]
printf 'ok 1 - explicit selection and preview\n'

refuse run harden yes kernel.dmesg_restrict fs.protected_hardlinks
refuse run harden yes kernel.dmesg_restrict kernel.dmesg_restrict
refuse run harden yes kernel.dmesg_restrict '$(touch marker)'
values 0 1 0
[[ ! -e $state/active ]]
printf 'ok 2 - missing, duplicate and unsupported controls abort the whole batch\n'

run harden yes "${controls[@]}"
values 1 2 1
[[ -f $state/active && $(stat -c %a "$state/active") == 600 ]]
cp "$state/active" "$tmp/saved"
refuse run harden yes "${controls[@]}"
cmp "$state/active" "$tmp/saved"
run rollback no
values 1 2 1
printf 'ok 3 - verified apply, preserved stronger values and active journal\n'

printf '2\n' > "$sys/fs/protected_fifos"
refuse run rollback yes
values 1 2 2
printf '1\n' > "$sys/fs/protected_fifos"
printf '00000000-2222-3333-4444-555555555555\n' > "$sys/kernel/random/boot_id"
refuse run rollback yes
printf '%s\n' "$boot" > "$sys/kernel/random/boot_id"
values 1 2 1
printf 'ok 4 - drift and prior boot blocked before rollback\n'

chmod 644 "$state/active"
refuse run rollback yes
chmod 600 "$state/active"
printf 'damage\n' >> "$state/active"
refuse run rollback yes
printf 'linux-baseline-v1 %s\nother.key 0 1\n' "$boot" > "$state/active"
digest=$(sha256sum < "$state/active")
printf '%s\n' "${digest%% *}" >> "$state/active"
refuse run rollback yes
cat "$tmp/saved" > "$state/active"
values 1 2 1
printf 'ok 5 - permissions, checksum and unknown journal key enforced\n'

exec 8< "$state"
flock -n 8
refuse run rollback yes
exec 8<&-
values 1 2 1
printf 'ok 6 - concurrent writer refused\n'

# Simulate an interrupted write by returning one setting to its prior value.
printf '0\n' > "$sys/kernel/dmesg_restrict"
run rollback yes
values 0 1 0
[[ ! -e $state/active ]]
refuse run rollback yes
run harden yes fs.protected_regular
[[ ! -e $state/active ]]
printf 'ok 7 - partial transaction recovery and no-op behavior\n'
