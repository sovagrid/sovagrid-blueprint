# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Existing-install Web setup must preserve data and recover the old route."""

import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[1] / "bootstrap/run.sh"
TEXT = SCRIPT.read_text()
CODE = TEXT.split("# SOVAGRID_BOOTSTRAP_WEB_CONFIGURE_PY\n", 1)[1].split("\nPY\n}", 1)[0]


def code():
    scope = {"__name__": "bootstrap_test"}
    exec(compile(CODE, str(SCRIPT), "exec"), scope)
    return scope


class WebConfigureTests(unittest.TestCase):
    def setUp(self):
        self.module = code()
        self.local_config = {"panel_path": "/control/panel/", "root_behavior": "untouched"}
        self.local = {"enabled": True, "config": self.local_config,
                      "expected_state_sha256": "a" * 64}
        self.disabled = {"enabled": False, "config": None, "expected_state_sha256": None}
        self.preview = {"expected_state_sha256": None, "source_manifest_sha256": "b" * 64}

    def test_local_to_public_preserves_existing_path_and_uses_cas(self):
        call = Mock(side_effect=[self.disabled, self.local, self.disabled,
                                 self.preview, {"url": "https://panel.example"}])
        validate = Mock(side_effect=lambda value: value)
        url = self.module["configure"]("panel.example", "", "", call, validate)
        self.assertEqual(url, "https://panel.example/control/panel/")
        self.assertEqual(call.call_args_list[2].args,
                         ("local_web.py", "disable", {"expected_state_sha256": "a" * 64}))
        request = call.call_args_list[-1].args[2]
        self.assertEqual(request["expected_state_sha256"], None)
        self.assertEqual(request["config"]["panel_path"], "/control/panel/")
        self.assertEqual(request["source_manifest_sha256"], "b" * 64)

    def test_public_failure_restores_original_local_config(self):
        failure = self.module["HelperError"]("certificate unavailable")
        call = Mock(side_effect=[self.disabled, self.local, self.disabled, failure,
                                 self.disabled, self.disabled, self.preview, {"ok": True}])
        with self.assertRaisesRegex(ValueError, "прежний локальный путь восстановлен"):
            self.module["configure"]("panel.example", "", "", call, lambda value: value)
        self.assertEqual(call.call_args_list[-1].args[2]["config"], self.local_config)
        self.assertEqual(call.call_args_list[-1].args[2]["expected_state_sha256"], None)

    def test_concurrent_change_is_not_overwritten_during_rollback(self):
        failure = self.module["HelperError"]("public failed")
        changed = {**self.disabled, "enabled": True}
        call = Mock(side_effect=[self.disabled, self.local, self.disabled, failure,
                                 changed, self.disabled])
        with self.assertRaisesRegex(ValueError, "восстановление локального пути не подтверждено"):
            self.module["configure"]("panel.example", "", "", call, lambda value: value)
        self.assertFalse(any(item.args[1] == "apply" for item in call.call_args_list))

    def test_invalid_config_does_not_disable_local_route(self):
        call = Mock(side_effect=[self.disabled, self.local])
        validate = Mock(side_effect=ValueError("invalid address"))
        with self.assertRaisesRegex(ValueError, "invalid address"):
            self.module["configure"]("https://invalid", "", "", call, validate)
        self.assertEqual(call.call_count, 2)

    def fixture(self, root):
        components = self.module["COMPONENTS"]
        hashes = {}
        for name in components:
            folder = root / name
            folder.mkdir(mode=0o755)
            payload = b"reviewed source\n"
            path = folder / "source.py"
            path.write_bytes(payload)
            path.chmod(0o644)
            hashes[path.relative_to(root).as_posix()] = hashlib.sha256(payload).hexdigest()
        raw = (json.dumps({"format": 1, "components": {name: {} for name in components},
                           "sha256": hashes}, sort_keys=True) + "\n").encode()
        (root / "sovagrid-bundle.json").write_bytes(raw)
        (root / "sovagrid-bundle.json").chmod(0o644)
        return hashlib.sha256(raw).hexdigest()

    def test_mismatched_manifest_or_source_refuses_before_import_or_helper(self):
        self.module["ROOT_UID"] = os.getuid()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = self.fixture(root)
            with patch.object(self.module["importlib"].util, "spec_from_file_location") as load:
                with self.assertRaisesRegex(ValueError, "другим выпуском SovaGrid"):
                    self.module["main"]([str(root), "0" * 64, "panel.example", "", ""])
                load.assert_not_called()
                (root / "sovagrid-blueprint/source.py").write_bytes(b"raise RuntimeError('untrusted')\n")
                with self.assertRaisesRegex(ValueError, "исходники изменены"):
                    self.module["main"]([str(root), expected, "panel.example", "", ""])
                load.assert_not_called()

    def test_exact_source_passes_and_symlink_is_refused(self):
        self.module["ROOT_UID"] = os.getuid()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = self.fixture(root)
            self.module["verify_source"](root, expected)
            path = root / "sovagrid-blueprint/source.py"
            path.unlink()
            path.symlink_to(root / "sovagrid-hub/source.py")
            with self.assertRaisesRegex(ValueError, "небезопасный путь"):
                self.module["verify_source"](root, expected)

    def test_retry_command_keeps_selected_path_and_root_behavior(self):
        prefix = TEXT.split("configure_web() {\n", 1)[0]
        result = subprocess.run(["bash", "-c", prefix + "\npublic_setup_retry_hint\n", "run.sh",
                                 "--public-address", "panel.example.org", "--panel-path", "/private/ops/",
                                 "--root-behavior", "redirect"], capture_output=True, text=True, check=True)
        arguments = shlex.split(result.stdout.splitlines()[-1])
        self.assertEqual(arguments[:4], ["bash", "-o", "pipefail", "-c"])
        self.assertIn("--configure-web --public-address panel.example.org", arguments[4])
        self.assertIn("--panel-path /private/ops/ --root-behavior redirect", arguments[4])

    def test_web_setup_timeout_gives_helper_time_to_roll_back(self):
        process = Mock(returncode=1)
        process.communicate.side_effect = [subprocess.TimeoutExpired("fixture", 480), (b"{}", None)]
        with patch.object(self.module["subprocess"], "Popen") as popen:
            popen.return_value.__enter__.return_value = process
            with self.assertRaisesRegex(ValueError, "истекло время настройки Web"):
                self.module["helper_call"](Path("/fixture"), "public_web.py", "apply", {"config": {}})
        process.terminate.assert_called_once_with()
        process.kill.assert_not_called()
        process.communicate.assert_called_with(timeout=180)


@unittest.skipUnless(shutil.which("bash"), "Bash is unavailable")
class InterruptedInstallTests(unittest.TestCase):
    """Exercise the published bootstrap tail, with all host mutations in a fixture."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for name in ("opt", "run", "var/lib"):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        self.reference = self.root / "verified-release"
        (self.reference / "sovagrid-blueprint").mkdir(parents=True)
        (self.reference / "sovagrid-bundle.json").write_text("verified manifest\n")
        self.failure = self.root / "fail-install"
        self.failure.touch()
        installer = self.reference / "sovagrid-blueprint/run.sh"
        installer.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$TEST_LOG"
[ ! -e "$TEST_INSTALL_FAILURE" ]
''')
        installer.chmod(0o755)
        self.source = self.root / "opt/sovagrid-src"
        self.record = self.root / "var/lib/sovagrid/.bootstrap-install"
        self.log = self.root / "installer-calls"
        self.web_log = self.root / "web-config"
        self.ssh_unit = "sshd.service"

    def run_bootstrap(self, *arguments):
        prefix = TEXT.split('\n[[ ${EUID} -eq 0 ]]', 1)[0]
        tail = TEXT.split('require_local_docker_target\nif [[ $setup_mode == configure ]]; then', 1)[1]
        tail = 'if [[ $setup_mode == configure ]]; then' + tail
        # Keep the actual install/resume branches. Replace Linux host boundaries
        # only; package installation and Docker are never invoked by this test.
        for absolute in ("/var/lib/", "/run/", "/opt/"):
            tail = tail.replace(absolute, str(self.root / absolute.lstrip("/")) + "/")
        expected_owner = f"{os.getuid()}:{os.getgid()}"
        prefix = prefix.replace("== 0:0", f"== {expected_owner}")
        prefix = prefix.replace("for path in /var /var/lib /var/lib/sovagrid; do",
                                "for path in " + " ".join(shlex.quote(str(self.root / name))
                                for name in ("var", "var/lib", "var/lib/sovagrid")) + "; do")
        prefix = prefix.replace('exec {descriptor}<"', 'descriptor=8; exec 8<"')
        prefix = prefix.replace("exec {descriptor}<&-", "exec 8<&-")
        prefix = prefix.replace("/proc/self/fd/$descriptor", "/dev/fd/$descriptor")
        tail = tail.replace("== 0:0:", f"== {expected_owner}:")
        verify = TEXT.split("verify_installed_source() {", 1)[1].split("\n}\n", 1)[0]
        verify = "verify_installed_source() {" + verify + "\n}\n"
        verify = verify.replace("== 0:0", f"== {expected_owner}")
        stat_command = shutil.which("gstat") or shutil.which("stat")
        move_command = shutil.which("gmv") or shutil.which("mv")
        fixtures = f'''
source_root={shlex.quote(str(self.source))}
install_resume_file={shlex.quote(str(self.record))}
manifest_sha256={hashlib.sha256((self.reference / "sovagrid-bundle.json").read_bytes()).hexdigest()}
stat() {{
  if [[ $1 == -Lc && $3 == /dev/fd/* ]]; then
    {shlex.quote(stat_command)} -c "$2" "$install_resume_file"
  else
    {shlex.quote(stat_command)} "$@"
  fi
}}
mv() {{ {shlex.quote(move_command)} "$@"; }}
flock() {{ :; }}
bootstrap_installation_guard() {{ :; }}
install() {{
  local -a arguments=()
  while (( $# )); do
    case $1 in -o|-g) shift 2 ;; *) arguments+=("$1"); shift ;; esac
  done
  command install "${{arguments[@]}}"
}}
download_verified_bundle() {{
  cp -R "$TEST_VERIFIED_SOURCE" "$1/source"
}}
systemctl() {{
  [[ $1 == show && $2 == "${{TEST_SSH_UNIT-sshd.service}}" ]] && printf 'loaded\\n'
  return 0
}}
python3() {{ return 99; }} # Resume must work even before Python is installed.
configure_web() {{ printf '%s\\n' "$public_address" "$panel_path" "$root_behavior" > "$TEST_WEB_LOG"; }}
'''
        env = {key: os.environ[key] for key in ("PATH", "TMPDIR") if key in os.environ}
        env.update(SOVAGRID_SETUP_NONINTERACTIVE="1", TEST_LOG=str(self.log),
                   TEST_INSTALL_FAILURE=str(self.failure), TEST_WEB_LOG=str(self.web_log),
                   TEST_VERIFIED_SOURCE=str(self.reference), TEST_SSH_UNIT=self.ssh_unit)
        return subprocess.run(["bash", "-c", prefix + verify + fixtures + tail,
                               "bootstrap_test", *arguments], env=env,
                              capture_output=True, text=True, check=False)

    def fail_install(self):
        result = self.run_bootstrap("--public-address", "panel.example", "--panel-path",
                                    "/private/ops/", "--root-behavior", "redirect")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.source.is_dir())
        return result

    def test_interrupted_install_prints_pinned_resume_and_keeps_transaction(self):
        result = self.fail_install()
        self.assertIn("--resume-install", result.stdout)
        self.assertIn("releases/download/server-v", result.stdout)
        self.assertNotIn("--configure-web", result.stdout)
        self.assertTrue(self.record.is_file())
        self.assertEqual(self.record.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.web_log.exists())

    def test_retry_points_to_resume_without_running_installer_again(self):
        self.fail_install()
        before = self.log.read_text()
        result = self.run_bootstrap()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--resume-install", result.stdout)
        self.assertEqual(self.log.read_text(), before)

    def test_explicit_resume_keeps_exact_source_flags_and_original_web_settings(self):
        self.fail_install()
        inode = self.source.stat().st_ino
        self.failure.unlink()
        self.ssh_unit = "ssh.service"  # Discovery must not change the stored journal selection.
        result = self.run_bootstrap("--resume-install")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text().splitlines()
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], calls[1])
        self.assertIn("--with-journal --journal-unit sshd.service", calls[1])
        self.assertEqual(self.source.stat().st_ino, inode)
        self.assertEqual(self.web_log.read_text().splitlines(),
                         ["panel.example", "/private/ops/", "redirect"])
        self.assertFalse(self.record.exists())
        again = self.run_bootstrap("--resume-install")
        self.assertNotEqual(again.returncode, 0)
        self.assertEqual(self.log.read_text().splitlines(), calls)

    def test_ssh_only_resume_keeps_empty_address_and_no_journal(self):
        self.ssh_unit = ""
        result = self.run_bootstrap("--public-address", "-")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.record.exists())
        self.failure.unlink()
        self.ssh_unit = "ssh.service"
        result = self.run_bootstrap("--resume-install")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text().splitlines()
        self.assertEqual(calls[0], calls[1])
        self.assertNotIn("--with-journal", calls[1])
        self.assertEqual(self.web_log.read_text().splitlines(),
                         ["", "/sovagrid/monitoring/", "untouched"])

    def test_different_release_resume_points_to_original_release_without_installing(self):
        self.fail_install()
        baseline = self.log.read_text()
        record = self.record.read_text().splitlines()
        record[1] = "server-v0.0.1"
        self.record.write_text("\n".join(record) + "\n")
        result = self.run_bootstrap("--resume-install")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("releases/download/server-v0.0.1/run.sh", result.stdout)
        self.assertEqual(self.log.read_text(), baseline)

    def test_resume_refuses_unknown_existing_install_without_mutation(self):
        shutil.copytree(self.reference, self.source)
        result = self.run_bootstrap("--resume-install")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.log.exists())
        self.assertFalse(self.record.exists())
        result = self.run_bootstrap()
        self.assertIn("--configure-web", result.stderr)
        self.assertFalse(self.log.exists())

    def test_resume_refuses_changed_missing_extra_and_linked_source_before_installer(self):
        self.fail_install()
        baseline = self.log.read_text()
        target = self.source / "sovagrid-blueprint/run.sh"
        original = target.read_bytes()
        for change in ("changed", "missing", "extra", "symlink", "hardlink"):
            with self.subTest(change=change):
                extra = self.source / "unexpected"
                if change == "changed":
                    target.write_text("exit 0\n")
                elif change == "missing":
                    target.unlink()
                elif change == "extra":
                    extra.write_text("unreviewed\n")
                elif change == "symlink":
                    target.unlink()
                    target.symlink_to(self.reference / "sovagrid-blueprint/run.sh")
                else:
                    os.link(target, extra)
                try:
                    result = self.run_bootstrap("--resume-install")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(self.log.read_text(), baseline)
                    self.assertTrue(self.record.exists())
                finally:
                    extra.unlink(missing_ok=True)
                    target.unlink(missing_ok=True)
                    target.write_bytes(original)
                    target.chmod(0o755)

    def test_resume_refuses_replaced_tree_and_unsafe_transaction(self):
        self.fail_install()
        baseline = self.log.read_text()
        original = self.root / "old-source"
        self.source.rename(original)
        shutil.copytree(original, self.source)
        result = self.run_bootstrap("--resume-install")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.log.read_text(), baseline)
        shutil.rmtree(self.source)
        original.rename(self.source)
        self.record.chmod(0o644)
        result = self.run_bootstrap("--resume-install")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.log.read_text(), baseline)


if __name__ == "__main__":
    unittest.main()
