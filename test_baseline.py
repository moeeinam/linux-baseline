"""Offline contract tests. No network, root access or live system checks."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "baseline.sh"
KERNEL = (ROOT / "example.sysctl").read_text()
SSH = (ROOT / "example.sshd").read_text()


class BaselineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.kernel = self.root / "kernel snapshot"
        self.kernel.write_text(KERNEL)
        self.ssh = self.root / "effective"
        self.ssh.write_text(SSH)

    def invoke(self, expected, *args):
        result = subprocess.run(
            ["bash", SCRIPT, *args], cwd=self.root, timeout=5,
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        if expected == 2:
            self.assertEqual(result.stdout, "")
            self.assertTrue(result.stderr.startswith("linux-baseline:"))
        else:
            self.assertEqual(result.stderr, "")
        return result.stdout

    def report(self, expected, *args):
        raw = self.invoke(expected, "--json", "--snapshot", self.kernel, *args)
        report = json.loads(raw)
        self.assertEqual(report["schema"], 1)
        self.assertEqual(report["kernel_source"], "snapshot")
        rows = report["checks"]
        keys = [row["key"] for row in rows]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(keys), 10 if report["ssh_selected"] else 7)
        for status in ("pass", "fail", "unknown"):
            self.assertEqual(report["summary"][status],
                             sum(r["status"] == status.upper() for r in rows))
        return report

    def test_kernel_only(self):
        report = self.report(0)
        self.assertFalse(report["ssh_selected"])
        self.assertEqual(report["summary"]["pass"], 7)

    def test_all_pass_and_crlf(self):
        self.kernel.write_bytes(KERNEL.rstrip().replace("\n", "\r\n").encode())
        self.ssh.write_text(SSH.replace("yes", "no"))
        self.assertEqual(self.report(0, "--sshd", self.ssh)["summary"]["pass"], 10)

    def test_stricter_settings(self):
        self.kernel.write_text(KERNEL.replace("kptr_restrict = 1", "kptr_restrict=2")
                              .replace("protected_fifos = 1", "protected_fifos=2"))
        self.assertEqual(self.report(0)["summary"]["pass"], 7)

    def test_example_mismatch(self):
        row = self.report(1, "--sshd", self.ssh)["checks"][-1]
        self.assertEqual(row["key"], "passwordauthentication")
        self.assertEqual((row["observed"], row["expected"]), ("yes", "no"))
        self.assertTrue(row["advice"])
        text = self.invoke(1, "--snapshot", self.kernel, "--sshd", self.ssh)
        self.assertIn("9 pass   /   1 fail   /   0 unknown", text)

    def test_missing_duplicate_and_bad_values(self):
        self.kernel.write_text("kernel.kptr_restrict=1\nkernel.kptr_restrict=2\n"
                               "kernel.randomize_va_space = 4\n")
        rows = self.report(3)["checks"]
        self.assertEqual([r["reason"] for r in rows[:3]],
                         ["invalid", "unavailable", "duplicate"])
        self.assertTrue(all(r["observed"] is None for r in rows))

    def test_failure_wins_over_unknown(self):
        self.kernel.write_text("kernel.randomize_va_space=0\n")
        report = self.report(1)
        self.assertEqual(report["summary"], {"pass": 0, "fail": 1, "unknown": 6})

    def test_no_secret_echo_or_shell_expansion(self):
        self.ssh.write_text("passwordauthentication $(touch marker)\n"
                            "permitrootlogin privatevalue\n"
                            "banner /private/location\n")
        report = self.report(3, "--sshd", self.ssh)
        self.assertEqual(report["summary"]["unknown"], 3)
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("marker", json.dumps(report))
        self.assertFalse((self.root / "marker").exists())

    def test_duplicate_sshd_context(self):
        self.ssh.write_text(SSH + "\n" + SSH)
        self.assertEqual(self.report(3, "--sshd", self.ssh)["summary"]["unknown"], 3)

    def test_reject_binary_and_oversize(self):
        for data in (b"\x00", b"a" * 262145):
            self.kernel.write_bytes(data)
            self.invoke(2, "--snapshot", self.kernel)

    def test_argument_errors(self):
        for args in [("--snapshot",), ("--sshd", self.root), ("--json", "--json"),
                     ("--snapshot", "absent"), ("--capture", "--snapshot", self.kernel),
                     ("--snapshot", self.kernel, "--snapshot", self.kernel), ("--apply",)]:
            with self.subTest(args=args):
                self.invoke(2, *args)


if __name__ == "__main__":
    unittest.main(verbosity=2)
