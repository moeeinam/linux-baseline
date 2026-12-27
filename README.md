# Linux Baseline

**Review Linux hardening settings before a change window.** Compare seven running kernel controls against a small, explicit policy. Add three OpenSSH checks when you have an effective configuration dump. Preview a selected kernel change set, then apply and reverse it during the same boot.

**Bash 4.4+** · **Read-only audit** · **Opt-in runtime changes** · **JSON v1**

## Try it offline

Run these commands from the repository root. The first example passes. The second reads a sample where password authentication is enabled. It shows a policy mismatch without changing SSH.

```bash
bash baseline.sh --snapshot example.sysctl
bash baseline.sh --snapshot example.sysctl --sshd example.sshd
```

```text
FAIL     passwordauthentication      yes                   target no
         [medium] Verify another login path and recovery access before disabling SSH password authentication.

9 pass   /   1 fail   /   0 unknown
```

## Collect and compare

```bash
# Inspect the current Linux namespace without elevated privileges.
bash baseline.sh

# Save a minimal snapshot with private permissions in a fresh directory.
umask 077
review=$(mktemp -d) || exit 1
bash baseline.sh --capture > "$review/kernel.txt"
bash baseline.sh --snapshot "$review/kernel.txt" --json
```

For SSH, pass the output of **one** `sshd -T` invocation from an authorized administrator. Capture each relevant connection context separately using [OpenSSH's `-C` option](https://man.openbsd.org/sshd#C) when `Match` blocks apply. A dump can contain local paths and identities. Store it privately and avoid uploading it to issue trackers.

```bash
# Use the review directory above. Run only where you have permission to read SSH settings.
sshd -T > "$review/sshd.txt" &&
  bash baseline.sh --snapshot "$review/kernel.txt" --sshd "$review/sshd.txt" --json
```

The checker never invokes sshd, requests credentials, installs packages, or changes a service. Pass effective output only. It cannot resolve includes, verify the origin of a dump, or tell whether the running daemon has reloaded a configuration.

## What gets checked

These are project policy choices for a general-purpose server. Priorities indicate review order. Adapt the decision to your workload, recovery model and distribution.

| Key | Accepted | Why review it |
| --- | --- | --- |
| `kernel.randomize_va_space` | 2 | Include heap randomization on supported architectures. Check legacy binaries. |
| `kernel.dmesg_restrict` | 1 | Limit access to kernel logs. Verify monitoring permissions. |
| `kernel.kptr_restrict` | 1 or 2 | Limit disclosure of kernel pointers printed with `%pK`. |
| `fs.protected_symlinks` | 1 | Restrict symlink following in world-writable sticky directories. |
| `fs.protected_hardlinks` | 1 | Restrict hard links to files owned by other users. |
| `fs.protected_regular` | 1 or 2 | Limit certain `O_CREAT` writes over existing files in shared sticky directories. |
| `fs.protected_fifos` | 1 or 2 | Apply similar protections to named pipes. |
| `PermitRootLogin` | no | Keep administration on named accounts. Review forced-command backup exceptions. |
| `PermitEmptyPasswords` | no | Disallow empty passwords if SSH password authentication is enabled. |
| `PasswordAuthentication` | no | Prefer a tested alternative. Review keyboard-interactive and MFA policy independently. |

Reference manuals cover [kernel controls](https://docs.kernel.org/admin-guide/sysctl/kernel.html), [filesystem controls](https://docs.kernel.org/admin-guide/sysctl/fs.html) and [OpenSSH settings](https://man.openbsd.org/sshd_config).

## Audit automation contract

| Exit | Meaning |
| --- | --- |
| 0 | All selected checks pass, or capture completed. |
| 1 | At least one observed value differs from policy, even if other evidence is missing. |
| 2 | Bad arguments, inaccessible file, NUL byte or file over 256 KiB. Diagnostics go to stderr. |
| 3 | Evidence is incomplete with no confirmed mismatch, or capture omitted unavailable values. |

`--json` returns `schema`, `kernel_source`, `ssh_selected`, `checks` and `summary`. Each check includes a stable key, status, priority, observed string or null, accepted values separated by `|`, reason and advice. Missing, invalid and repeated values yield `UNKNOWN`. Check `ssh_selected` in automation if SSH evidence is required.

The snapshot reader accepts lowercase `key = value` rows and SSH accepts lowercase `key value` rows. It ignores unrelated settings and emits only recognized values. Keep both inputs as small regular text files from trusted collectors. Runtime results reflect the current namespace and may differ in containers or WSL. This review does not cover persistence across boot, full authentication policy, package updates, firewall exposure, or compliance.

## Before changing anything

1. Record the current values, back up affected configuration files, and verify console or recovery access.
2. Stage one change at a time. Test monitoring, shared directories and backup jobs. For SSH, validate with `sshd -t`, keep the original session open and verify a second administrator login.
3. If checks regress, restore the saved files and earlier runtime values through your approved change process. Recheck effective settings and service behavior.

## Optional runtime hardening

`harden.sh` is separate from the audit. It accepts only the seven exact kernel keys above. It raises a setting to the lowest accepted value and preserves existing stronger values. It cannot change SSH, logins, firewalls, startup files or persistent policy. It requires GNU coreutils and [util-linux flock](https://man7.org/linux/man-pages/man1/flock.1.html).

Start with an unprivileged preview. Select only controls that fit the target system.

```bash
/bin/bash -p harden.sh kernel.dmesg_restrict fs.protected_hardlinks
```

Use a reviewed, administrator-owned copy in a trusted directory on a disposable Linux VM first. Avoid shared kernels, containers and managed hosts where another controller owns these settings. The following **changes running kernel settings** and requires an authorized root shell.

```bash
/bin/bash -p harden.sh --apply kernel.dmesg_restrict fs.protected_hardlinks
bash baseline.sh
```

The tool locks a private directory under `/run`, validates the full selection, and records the original and desired values in `/run/linux-baseline/active` before the first write. It rereads controls before and after each write. Only one active change set is allowed. A completed rollback retires the journal. Otherwise the change set is limited to the current boot. See [runtime sysctl behavior](https://man7.org/linux/man-pages/man8/sysctl.8.html).

Preview the complete rollback as root. The second command **restores the recorded values**.

```bash
/bin/bash -p harden.sh --rollback
/bin/bash -p harden.sh --rollback --apply
```

**If something fails**, stop and review the current measurements against your saved snapshot. A batch spans several kernel writes and can stop midway. Rollback accepts each control at either its recorded original or applied value so an interrupted batch can be recovered. An unexpected third value blocks reversal. The lock coordinates copies of this tool only. Another controller can race a write, and a later change to the same value is indistinguishable. Resolve conflicting changes with the system owner before proceeding.

The journal is checked for ownership, permissions, boot identity, allowed transitions and accidental corruption. Its checksum cannot establish trust against a privileged editor. If the journal is damaged or missing, use the independent pre-change snapshot and your system recovery procedure. Never edit the journal to force a rollback.

## Tests

Run `python3 test_baseline.py` with Python 3.9+ and Bash. The suite uses temporary synthetic files and the Python standard library. It covers parsing, JSON, exit precedence, duplicate evidence, malformed data, oversized files and input redaction.

Run `/bin/bash -p test_harden.sh` as a regular user. The tests exercise the transaction logic with private temporary files, covering preview, stronger settings, repeated apply, drift, damaged journals, boot changes, locking and interrupted rollback. They do not change real sysctls or establish compatibility with a given production kernel.
