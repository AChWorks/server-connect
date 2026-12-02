#!/usr/bin/env python3
"""Regression cases for scope selection, including real Git deletion/rename."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("ci_scope", Path(__file__).with_name("ci-scope.py"))
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)


class ScopeTest(unittest.TestCase):
    def test_lanes(self):
        cases = [
            (["README.md", "AGENTS.md", "docs/ACCEPTANCE.md", "docs/sub/new.md"], set()),
            (["docs/ACCEPTANCE.md", "cmd/server-connect/operator_ui.go"], {"go_cmd", "terminal", "installed"}),
            (["cmd/server-connect/operator_ui_test.go"], {"go_cmd"}),
            (["internal/sc/smart_native_recovery_linux_test.go"], {"go_internal", "installed"}),
            (["internal/sc/data/iran-dbip-lite-2026-10.json"], {"go", "package", "installed"}),
            (["cmd/server-connect/main.go"], {"go_cmd", "terminal", "package", "installed"}),
            (["bundle/server-connect.service"], {"package", "installed"}),
            (["third_party/publicsuffix/LICENSE"], {"package", "installed"}),
            (["LICENSE"], {"package", "installed"}),
            (["scripts/bootstrap-online.sh"], {"bootstrap", "package", "terminal", "online", "installed"}),
            (["scripts/test_bootstrap_online.py"], {"bootstrap"}),
            (["scripts/make-release-index.py"], {"package"}),
            (["scripts/qa/test-terminal-ux.py"], {"terminal"}),
            (["internal/sc/apt_test.go"], {"go_internal"}),
            (["internal/sc/activation_journal_test.go"], {"go_internal", "race"}),
            (["internal/sc/new_guest_helper_test.go"], {"go_internal", "installed"}),
            (["scripts/qa/test-wp-fcgi-check.py"], {"fixtures"}),
            (["scripts/qa/host-wordpress-fpm.sh"], {"installed"}),
            (["scripts/qa/test-ci-scope.py"], {"policy"}),
            ([".github/workflows/installed-host-qa.yml"], {"policy", "installed"}),
            (["scripts/release-auth.py"], {"bootstrap", "package", "installed"}),
            (["scripts/qa/test-field-netns-recovery.py"], {"field"}),
            (["scripts/qa/native-startup-concurrent-syn.py"], {"field"}),
            (["scripts/qa/test-debian12-proxy-lifecycle.py"], {"package"}),
            ([".github/workflows/ci.yml"], scope.LANES - {"installed"}),
            (["scripts/qa/ci-scope.py"], scope.LANES),
            (["scripts/qa/new-installed-helper.sh"], scope.LANES),
            (["vendor/new.go"], scope.LANES),
            (["new-runtime-file"], scope.LANES),
            (["docs/new-runtime.json"], scope.LANES),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                self.assertEqual(scope.classify(paths), expected)
        self.assertEqual(scope.classify(["README.md", "scripts/qa/test-terminal-ux.py",
                                         "scripts/qa/test-field-udp-dns-wire.py"]), {"terminal", "field"})

    def test_complete_git_diff_includes_renames_and_deletions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(["git", "-C", tmp, *args], text=True).strip()
            git("init", "-q")
            git("config", "user.name", "CI Scope QA")
            git("config", "user.email", "ci-scope@example.invalid")
            (root / "cmd/server-connect").mkdir(parents=True)
            (root / "docs").mkdir()
            runtime = root / "cmd/server-connect/operator_ui.go"
            runtime.write_text("old source")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            runtime.rename(root / "docs/retired.md")
            for i in range(3101):
                (root / "docs" / f"{i}.md").write_text("documentation")
            git("add", "-A")
            git("commit", "-qm", "candidate")
            output = subprocess.check_output(
                ["python3", str(Path(scope.__file__).resolve()), "--base", base],
                cwd=tmp, text=True)
            self.assertIn("go_cmd=true\n", output)
            self.assertIn("installed=true\n", output)
            self.assertIn("online=false\n", output)
            previous = git("rev-parse", "HEAD")
            (root / "docs" / "retired.md").unlink()
            git("add", "-A")
            git("commit", "-qm", "docs only")
            output = subprocess.check_output(
                ["python3", str(Path(scope.__file__).resolve()), "--base", previous],
                cwd=tmp, text=True)
            self.assertTrue(all(line.endswith("=false") for line in output.splitlines()))

    def test_explicit_full_qualification(self):
        output = subprocess.check_output(
            ["python3", str(Path(scope.__file__).resolve()), "--full"], text=True)
        self.assertEqual(set(output.splitlines()),
                         {f"{lane}=true" for lane in scope.LANES | {"candidate"}})


if __name__ == "__main__":
    unittest.main()
