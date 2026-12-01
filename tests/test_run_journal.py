# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Exercise the real run.sh argument parser without touching a server."""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "run.sh"


class JournalInstallSafety(unittest.TestCase):
    def test_disable_revokes_agent_before_stopping_broker(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertLess(source.index('value["allow_systemd_journal"] = False'),
                        source.index('systemctl disable --now sovagrid-journal-control.socket'))
        self.assertIn('if (( journal_disable_requested )); then', source)
        self.assertIn('if (( with_journal )); then', source)
        self.assertNotIn('usermod -aG systemd-journal sovagrid', source)


class JournalInstallArguments(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("bash") is None:
            raise unittest.SkipTest("Bash is unavailable")
        version = subprocess.check_output(["bash", "-c", "printf '%s' \"${BASH_VERSINFO[0]}\""])
        if int(version) < 4:
            raise unittest.SkipTest("run.sh targets Ubuntu Bash 4+")
        source = SOURCE.read_text(encoding="utf-8")
        start = source.index("hub_only=0\n")
        end = source.index("if (( ! hub_only )) && [[ -f /etc/sovagrid/.terminal-unit-managed-by-run-sh ]]", start)
        cls.parser = (
            "set -euo pipefail\n"
            "die() { printf '%s\\n' \"$*\" >&2; exit 1; }\n"
            + source[start:end]
            + "printf 'OK:%s:%s\\n' \"$journal_requested\" \"${#journal_units[@]}\"\n"
        )

    def invoke(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", "-c", self.parser, "sovagrid", *args],
                              capture_output=True, text=True)

    def test_explicit_allowlist(self) -> None:
        result = self.invoke("--journal-unit", "ssh.service", "--with-journal",
                             "--journal-unit", "nginx@site-1.service")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK:1:2", result.stdout)
        disabled = self.invoke("--disable-journal")
        self.assertEqual(disabled.returncode, 0, disabled.stderr)
        self.assertIn("OK:0:0", disabled.stdout)

    def test_unsafe_or_missing_options_fail_before_install(self) -> None:
        cases = [
            ("--with-journal",),
            ("--journal-unit", "ssh.service"),
            ("--with-journal", "--journal-unit"),
            ("--with-journal", "--journal-unit", "ssh.service;id"),
            ("--with-journal", "--journal-unit", "ssh.service", "--journal-unit", "ssh.service"),
            ("--with-journal", "--with-journal", "--journal-unit", "ssh.service"),
            ("--disable-journal", "--with-journal", "--journal-unit", "ssh.service"),
            ("--disable-journal", "--journal-unit", "ssh.service"),
            ("--with-journal", *(part for _ in range(17) for part in ("--journal-unit", f"svc{_}.service"))),
        ]
        for args in cases:
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("OK:", result.stdout)


@unittest.skipUnless(shutil.which("bash"), "Bash is unavailable")
class JournalInstallPreparation(unittest.TestCase):
    """Run actual journal preparation twice after an injected later failure."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.etc = self.root / "etc"
        self.config = self.etc / "sovagrid"
        self.units = self.etc / "systemd/system"
        self.config.mkdir(parents=True)
        self.config.chmod(0o750)
        self.units.mkdir(parents=True)
        self.directory = self.etc / "sovagrid-journal"
        self.marker = self.config / ".journal-managed-by-run-sh"
        self.receipt = self.directory / ".prepared-by-run-sh"
        text = SOURCE.read_text()
        self.phase = text.split("journal_install_preflight() {", 1)[1].split("container_inventory_preflight() {", 1)[0]
        self.phase = "journal_install_preflight() {" + self.phase + "\njournal_install_prepare\n"
        self.phase = self.phase.replace("/etc", str(self.etc))

    def invoke(self, suffix: str = "", **environment: str) -> subprocess.CompletedProcess[str]:
        stat_command = shlex.quote(shutil.which("gstat") or shutil.which("stat"))
        move_command = shlex.quote(shutil.which("gmv") or shutil.which("mv"))
        fixtures = f'''set -euo pipefail
umask 077
with_journal=1
journal_requested=1
die() {{ printf '%s\\n' "$*" >&2; exit 1; }}
chown() {{ :; }}
stat() {{
  local format=$2 path=${{@: -1}} owner=root group=root mode links
  mode=$({stat_command} -c %a "$path")
  links=$({stat_command} -c %h "$path")
  case $path in
    "$TEST_JOURNAL_DIR"|*/.sovagrid-journal-prepare.*) group=sovagrid-journal ;;
    "$TEST_CONFIG_DIR") group=sovagrid ;;
  esac
  [[ $path != "${{TEST_BAD_OWNER:-}}" ]] || owner=foreign
  [[ $path != "${{TEST_BAD_GROUP:-}}" ]] || group=foreign
  case $format in
    '%U') printf '%s\\n' "$owner" ;;
    '%U:%G:%a') printf '%s:%s:%s\\n' "$owner" "$group" "$mode" ;;
    '%U:%G:%a:%h') printf '%s:%s:%s:%s\\n' "$owner" "$group" "$mode" "$links" ;;
    *) {stat_command} "$@" ;;
  esac
}}
mv() {{
  local destination=${{@: -1}}
  {move_command} "$@"
  if [[ $destination == "$TEST_JOURNAL_DIR" && ${{TEST_FAIL_AFTER_DIRECTORY:-0}} == 1 ]]; then return 97; fi
  if [[ $destination == "$TEST_JOURNAL_MARKER" && ${{TEST_FAIL_AFTER_MARKER:-0}} == 1 ]]; then return 98; fi
  if [[ $destination == "${{TEST_FAIL_UNIT:-}}" ]]; then return 97; fi
}}
install() {{
  local -a arguments=()
  while (( $# )); do
    case $1 in -o|-g) shift 2 ;; *) arguments+=("$1"); shift ;; esac
  done
  command install "${{arguments[@]}}"
  if [[ ${{arguments[@]: -1}} == "${{TEST_FAIL_UNIT:-}}" ]]; then return 97; fi
}}
systemd-analyze() {{ :; }}
'''
        env = {key: os.environ[key] for key in ("PATH", "TMPDIR") if key in os.environ}
        env.update(TEST_JOURNAL_DIR=str(self.directory), TEST_CONFIG_DIR=str(self.config),
                   TEST_JOURNAL_MARKER=str(self.marker), PYTHONDONTWRITEBYTECODE="1", **environment)
        return subprocess.run(["bash", "-c", fixtures + self.phase + "\n" + suffix],
                              capture_output=True, text=True, env=env, timeout=15)

    def test_build_failure_leaves_retryable_journal_preparation(self) -> None:
        first = self.invoke("exit 96")
        self.assertEqual(first.returncode, 96, first.stderr)
        self.assertTrue(self.directory.is_dir())
        second = self.invoke()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertTrue(self.marker.is_file())
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.receipt.exists())
        self.assertEqual(list(self.units.iterdir()), [])

    def test_new_directory_receipt_survives_interrupted_marker_publication(self) -> None:
        first = self.invoke(TEST_FAIL_AFTER_DIRECTORY="1")
        self.assertEqual(first.returncode, 97, first.stderr)
        self.assertTrue(self.receipt.is_file())
        self.assertFalse(self.marker.exists())
        inode = self.directory.stat().st_ino
        second = self.invoke()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self.directory.stat().st_ino, inode)
        self.assertTrue(self.marker.exists())
        self.assertFalse(self.receipt.exists())

    def test_marker_published_before_later_policy_and_service_failure(self) -> None:
        first = self.invoke(TEST_FAIL_AFTER_MARKER="1")
        self.assertEqual(first.returncode, 98, first.stderr)
        self.assertTrue(self.marker.exists())
        self.assertTrue(self.receipt.exists())
        # Actual later journal code may have published one unit and its policy
        # before a broker probe fails; ownership must already be recorded.
        unit = self.units / "sovagrid-journal-control.service"
        unit.write_text("reviewed unit\n")
        (self.directory / "units.json").write_text('{"units":["sshd.service"]}\n')
        second = self.invoke()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(unit.read_text(), "reviewed unit\n")

    def test_unmanaged_directory_or_unit_is_never_adopted(self) -> None:
        self.directory.mkdir(mode=0o750)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.marker.exists())
        self.directory.rmdir()
        unit = self.units / "sovagrid-journal-control.service"
        unit.write_text("foreign unit\n")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.directory.exists())
        self.assertEqual(unit.read_text(), "foreign unit\n")

    def unit_phase(self, name: str) -> str:
        text = SOURCE.read_text()
        guard_start = text.index("# Refuse foreign host units")
        guard_end = text.index("journal_install_preflight() {")
        guards = text[guard_start:guard_end]
        if name == "inventory":
            start = text.index('install -o root -g root -m 0644 "$source_root/sovagrid-vpn/deploy/sovagrid-vpn-status.service"')
            start = min(start, text.index('if [[ ! -e /etc/sovagrid/.vpn-unit-managed-by-run-sh'))
            end = text.index("\nsystemctl daemon-reload", start)
        elif name == "vpn":
            start = text.index('  systemd-analyze verify "$source_root/sovagrid-vpn/deploy/sovagrid-vpn-control.service"')
            end = text.index("\n  systemctl daemon-reload", start)
        elif name == "terminal":
            start = text.index('  systemd-analyze verify "$source_root/sovagrid-agent/deploy/sovagrid-terminal-control.service"')
            end = text.index("\nfi\nif (( with_journal )); then", start)
        else:
            start = text.index("unit=/etc/systemd/system/sovagrid-agent.service\n")
            end = text.index("\nsystemctl daemon-reload", start)
        helper = "installation_sync() {" + text.split("installation_sync() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
        source_root = self.root / "source"
        for component, units in (("sovagrid-vpn", ("sovagrid-vpn-status.service", "sovagrid-vpn-status.timer",
                                                 "sovagrid-vpn-control.service", "sovagrid-vpn-control.socket")),
                                 ("sovagrid-agent", ("sovagrid-terminal-control.service", "sovagrid-terminal-control.socket",
                                                     "sovagrid-agent.service"))):
            directory = source_root / component / "deploy"
            directory.mkdir(parents=True, exist_ok=True)
            for unit in units:
                (directory / unit).write_text("reviewed unit\n")
        prelude = (f"source_root={shlex.quote(str(source_root))}\n"
                   'blueprint_dir=$source_root/sovagrid-blueprint\n'
                   'hub_only=0; with_terminal=1; with_wireguard=1\n'
                   'release_feed_marker=$source_root/missing-feed; backup_broker_marker=$source_root/missing-backup\n'
                   'external_apply_marker=$source_root/missing-apply; external_apply_unit=$source_root/missing-unit\n'
                   'external_apply_ledger=$source_root/missing-ledger; web_agent_marker=$source_root/missing-web\n')
        return (helper + prelude + guards + text[start:end]).replace("/etc", str(self.etc))

    def test_unit_publication_failure_retries_without_adopting_foreign_units(self) -> None:
        phases = (("inventory", "sovagrid-vpn-status.service", ".vpn-unit-managed-by-run-sh"),
                  ("vpn", "sovagrid-vpn-control.service", ".vpn-control-managed-by-run-sh"),
                  ("terminal", "sovagrid-terminal-control.service", ".terminal-unit-managed-by-run-sh"),
                  ("agent", "sovagrid-agent.service", ".agent-unit-managed-by-run-sh"))
        for name, first_unit, marker_name in phases:
            with self.subTest(phase=name):
                self.phase = self.unit_phase(name)
                first_path = self.units / first_unit
                try:
                    first = self.invoke(TEST_FAIL_UNIT=str(first_path))
                    self.assertEqual(first.returncode, 97, first.stderr)
                    self.assertTrue(first_path.is_file())
                    second = self.invoke()
                    self.assertEqual(second.returncode, 0, second.stderr)
                    marker = self.config / marker_name
                    self.assertTrue(marker.is_file())
                    self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
                    for path in self.units.iterdir():
                        path.unlink()
                    for path in self.config.iterdir():
                        path.unlink()
                    first_path.write_text("foreign unit\n")
                    rejected = self.invoke()
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertFalse(marker.exists())
                    self.assertEqual(first_path.read_text(), "foreign unit\n")
                    first_path.unlink()
                finally:
                    for path in self.units.iterdir():
                        path.unlink()
                    for path in self.config.iterdir():
                        path.unlink()

    def test_preexisting_timer_links_and_unsafe_unit_markers_refuse_before_publication(self) -> None:
        phases = (("inventory", "sovagrid-vpn-status.timer", ".vpn-unit-managed-by-run-sh"),
                  ("vpn", "sovagrid-vpn-control.socket", ".vpn-control-managed-by-run-sh"),
                  ("terminal", "sovagrid-terminal-control.socket", ".terminal-unit-managed-by-run-sh"),
                  ("agent", "sovagrid-agent.service", ".agent-unit-managed-by-run-sh"))
        for name, unit_name, marker_name in phases:
            with self.subTest(phase=name):
                self.phase = self.unit_phase(name)
                unit = self.units / unit_name
                marker = self.config / marker_name
                unit.symlink_to(self.root / "missing-unit")
                try:
                    self.assertNotEqual(self.invoke().returncode, 0)
                    self.assertFalse(marker.exists())
                    self.assertTrue(unit.is_symlink())
                finally:
                    unit.unlink()
                marker.write_text("")
                marker.chmod(0o644)
                try:
                    self.assertNotEqual(self.invoke().returncode, 0)
                    self.assertEqual(list(self.units.iterdir()), [])
                    self.assertEqual(marker.stat().st_mode & 0o777, 0o644)
                finally:
                    marker.unlink()

    def test_inner_enrollment_dispatch_uses_receipt_and_keeps_incomplete_pair_refusal(self) -> None:
        text = SOURCE.read_text()
        start = text.index("agent_config=/etc/sovagrid/agent.json\n")
        end = text.index('\n[[ ! -L $agent_config && ! -L $agent_token ]]', start)
        self.phase = text[start:end].replace("/etc", str(self.etc))
        log = self.root / "enroll-calls"
        password = self.config / "admin-password"
        password.write_text("fixture\n")
        password.chmod(0o600)
        self.phase = (f"admin_password={shlex.quote(str(password))}\n"
                      "blueprint_dir=/verified/sovagrid-blueprint\n"
                      "stat() { printf '0:600\\n'; }\n"
                      "hostname() { printf 'host\\n'; }\n"
                      "getent() { printf 'sovagrid:x:123:\\n'; }\n"
                      f"python3() {{ printf called >> {shlex.quote(str(log))}; }}\n" + self.phase)
        token = self.config / "agent.token"
        config = self.config / "agent.json"
        receipt = self.config / ".agent-enrollment-pending.json"
        token.write_text("fixture-token\n")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(log.exists())
        receipt.write_text("receipt is validated by the pinned helper\n")
        password.unlink()  # A durable receipt recovers locally without an admin login.
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(log.read_text(), "called")
        receipt.unlink()
        config.write_text("{}\n")
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(log.read_text(), "called")

    def test_receipt_must_be_exact_private_regular_single_link_file(self) -> None:
        self.directory.mkdir(mode=0o750)
        for kind in ("content", "mode", "symlink", "hardlink"):
            with self.subTest(kind=kind):
                outside = self.root / "outside"
                self.receipt.write_text("SOVAGRID_JOURNAL_PREPARED_V1\n")
                self.receipt.chmod(0o600)
                if kind == "content":
                    self.receipt.write_text("foreign\n")
                elif kind == "mode":
                    self.receipt.chmod(0o644)
                elif kind == "symlink":
                    self.receipt.unlink()
                    outside.write_text("SOVAGRID_JOURNAL_PREPARED_V1\n")
                    self.receipt.symlink_to(outside)
                else:
                    os.link(self.receipt, outside)
                try:
                    self.assertNotEqual(self.invoke().returncode, 0)
                    self.assertFalse(self.marker.exists())
                finally:
                    self.receipt.unlink()
                    outside.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
