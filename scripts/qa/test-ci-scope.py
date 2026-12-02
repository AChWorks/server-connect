#!/usr/bin/env python3
"""Regression cases for scope selection, including real Git deletion/rename."""
import importlib.util
import os
import re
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
            (["README.md", "AGENTS.md", "achworks.yaml", "docs/ACCEPTANCE.md", "docs/sub/new.md"], set()),
            (["docs/OFFLINE-DISTRIBUTION.md"], {"examples"}),
            (["scripts/qa/test-package-targets.py"], {"package_contract"}),
            (["scripts/qa/test-installed-release-provenance.py"], {"package_contract"}),
            (["scripts/qa/ci-go-scope/main.go"], scope.LANES),
            (["docs/ACCEPTANCE.md", "cmd/server-connect/operator_ui.go"], {"go_cmd", "cli_smoke", "terminal", "installed"}),
            (["cmd/server-connect/operator_ui_test.go"], {"go_cmd"}),
            (["internal/sc/smart_native_recovery_linux_test.go"], {"go_internal", "installed"}),
            (["internal/sc/data/iran-dbip-lite-2026-10.json"], {"go", "package", "package_contract", "installed"}),
            (["cmd/server-connect/main.go"], {"go_cmd", "cli_smoke", "terminal", "package", "package_contract", "installed"}),
            (["bundle/server-connect.service"], {"package", "package_contract", "installed"}),
            (["third_party/publicsuffix/LICENSE"], {"package", "package_contract", "installed"}),
            (["LICENSE"], {"package", "package_contract", "installed"}),
            (["scripts/bootstrap-online.sh"], {"bootstrap", "bootstrap_ux", "package", "package_contract", "online", "installed"}),
            (["scripts/test_bootstrap_online.py"], {"bootstrap"}),
            (["scripts/make-release-index.py"], {"package", "package_contract"}),
            (["scripts/qa/test-terminal-ux.py"], {"terminal", "bootstrap_ux"}),
            (["internal/sc/apt_test.go"], {"go_internal"}),
            (["internal/sc/activation_journal_test.go"], {"go_internal", "race"}),
            (["internal/sc/new_guest_helper_test.go"], {"go_internal", "race", "installed"}),
            (["internal/sc/profile_test.go"], {"go_internal", "race"}),
            (["internal/sc/activation_journal_fixtures_test.go"], {"go_internal", "race"}),
            (["internal/sc/isolated_subprocess_test.go"], {"go_internal", "race"}),
            (["scripts/qa/test-wp-fcgi-check.py"], {"fixtures"}),
            (["scripts/qa/host-wordpress-fpm.sh"], {"installed"}),
            (["scripts/qa/test-ci-scope.py"], {"policy"}),
            ([".github/workflows/installed-host-qa.yml"], {"policy", "installed"}),
            (["scripts/release-auth.py"], {"bootstrap", "package", "package_contract", "installed"}),
            (["scripts/qa/test-field-netns-recovery.py"], {"field"}),
            (["scripts/qa/native-startup-concurrent-syn.py"], {"field"}),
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
                                         "scripts/qa/test-field-udp-dns-wire.py"]), {"terminal", "bootstrap_ux", "field"})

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
            self.assertIn("cli_smoke=true\n", output)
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

    def test_content_selection_on_real_git_blobs(self):
        checkout = Path(__file__).resolve().parents[2]
        path = "cmd/server-connect/operator_ui.go"
        # Stable, deliberately synthetic menu structure. A legitimate edit
        # to the actual product's captions must not invalidate these cases.
        original = """package main

type operatorPresenter struct{}
func (p operatorPresenter) menuRow(labels ...string) {}
func (p operatorPresenter) menu() {
    p.menuRow("1 Overview", "2 Profiles")
    p.menuRow("7 Disconnect", "22 Guard Status")
}
"""
        code = "package sc\n\n// Description.\nfunc value() string { return `// raw string` }\n"
        doc = "Text\n```sh\necho first\n```\n```sh\necho second\n```\n"
        profile = "package sc\nimport \"testing\"\nfunc TestSharedLifecycleFlockSerializesIndependentOperations(t *testing.T) { t.Log(1) }\n"
        entrypoint = "package main\nfunc main() { println(1) }\n"
        example = """package sc
import "fmt"

// Explanation.
func Example_value() {
    // Description of the operation.
    fmt.Println("first")
    // Output:
    // first
}
"""
        example_without_output = example.replace("    // Output:\n    // first\n", "")
        baseline = {
            path: original,
            "internal/sc/example.go": code,
            "internal/sc/profile_test.go": profile,
            "cmd/server-connect/main.go": entrypoint,
            "internal/sc/apt_test.go": example,
            "cmd/server-connect/main_test.go": example.replace("package sc", "package main_test", 1),
            "docs/OFFLINE-DISTRIBUTION.md": doc,
            "README.md": "Original\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(["git", "-C", tmp, *args], text=True).strip()
            def write(name, content):
                f = root / name
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(content)
            git("init", "-q")
            git("config", "user.name", "CI Scope QA")
            git("config", "user.email", "ci-scope@example.invalid")
            write(scope.GO_COMPARE, (checkout / scope.GO_COMPARE).read_text())
            for name, content in baseline.items():
                write(name, content)
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            cwd = os.getcwd()
            try:
                os.chdir(tmp)
                cases = [
                    ({path: original.replace("1 Overview", "1 Summary")}, set()),
                    ({path: original.replace("1 Overview", "1 Connection information")}, {"layout"}),
                    ({path: original.replace("1 Overview", "1 \u72b6\u6001")}, {"layout"}),
                    ({path: original.replace("1 Overview", "2 Overview")}, {"go_cmd", "cli_smoke", "terminal", "installed"}),
                    ({path: original.replace("7 Disconnect", "7 Stop")}, {"go_cmd", "cli_smoke", "terminal", "installed"}),
                    ({"internal/sc/example.go": code.replace("Description.", "More explanation.")}, set()),
                    ({"internal/sc/example.go": code.replace("// raw string", "// changed raw string")}, {"go", "terminal", "installed"}),
                    ({"internal/sc/example.go": "//go:build windows\n\n" + code}, {"go", "terminal", "installed"}),
                    ({"internal/sc/profile_test.go": profile.replace("t.Log(1)", "t.Log(2)")}, {"go_internal", "race"}),
                    ({"cmd/server-connect/main.go": entrypoint.replace("println(1)", "println(2)")},
                     {"go_cmd", "cli_smoke", "terminal", "installed", "package", "package_contract"}),
                    # The semantic Go output expectation is part of the
                    # test even when the executable token stream is unchanged.
                    ({"internal/sc/apt_test.go": example.replace("// first", "// second")}, {"go_internal"}),
                    ({"internal/sc/apt_test.go": example_without_output}, {"go_internal"}),
                    ({"internal/sc/apt_test.go": example.replace("// Output:", "// Unordered output:")}, {"go_internal"}),
                    ({"internal/sc/apt_test.go": example.replace("// first", "// first\n    // second")}, {"go_internal"}),
                    ({"internal/sc/apt_test.go": example.replace("    // first\n", "")}, {"go_internal"}),
                    ({"internal/sc/apt_test.go": example.replace("// Output:", "// output:")}, set()),
                    ({"internal/sc/apt_test.go": example.replace("Explanation.", "Revised explanation.").replace("Description of the operation.", "New explanation.")}, set()),
                    ({"cmd/server-connect/main_test.go": example.replace("package sc", "package main_test", 1).replace("// first", "// second")}, {"go_cmd"}),
                    ({"docs/OFFLINE-DISTRIBUTION.md": doc.replace("Text", "Edited prose")}, set()),
                    ({"docs/OFFLINE-DISTRIBUTION.md": doc.replace("echo first", "echo changed")}, {"examples"}),
                    ({path: original.replace("1 Overview", "1 Summary"), "README.md": "Updated\n",
                      "internal/sc/example.go": code.replace("raw string", "new value")}, {"go", "terminal", "installed"}),
                ]
                for i, (changed, expected) in enumerate(cases):
                    with self.subTest(case=i):
                        for name, content in baseline.items():
                            write(name, content)
                        for name, content in changed.items():
                            write(name, content)
                        git("add", ".")
                        git("commit", "-qm", f"case {i}")
                        self.assertEqual(scope.classify_diff(base, "HEAD", base), expected)
                # Reverse the no-output and empty-output cases to prove
                # additions schedule execution as well as removals.
                for output in ("    // Output:\n    // first\n",
                               "    // Output:\n",
                               "    // Unordered output:\n    // first\n"):
                    with self.subTest(added_output=output):
                        for name, content in baseline.items():
                            write(name, content)
                        write("internal/sc/apt_test.go", example_without_output)
                        git("add", ".")
                        git("commit", "-qm", "no output")
                        before = git("rev-parse", "HEAD")
                        write("internal/sc/apt_test.go", example_without_output.replace("\n}", "\n" + output + "}"))
                        git("add", ".")
                        git("commit", "-qm", "add output")
                        self.assertEqual(scope.classify_diff(before, "HEAD", base), {"go_internal"})
                # New helpers/policy revisions cannot be treated as comments.
                write(scope.GO_COMPARE, "package main\nfunc main() {}\n")
                git("add", ".")
                git("commit", "-qm", "changed selector")
                self.assertEqual(scope.classify_diff(base, "HEAD", base), scope.LANES)
            finally:
                os.chdir(cwd)

    def test_workflow_consumer_coverage(self):
        checkout = Path(__file__).resolve().parents[2]
        workflow = (checkout / ".github/workflows/ci.yml").read_text()
        race_pattern = re.search(r"go test -race ./internal/sc -run '([^']+)'", workflow)
        self.assertIsNotNone(race_pattern)
        pattern = re.compile(race_pattern.group(1))
        roots = []
        for path in sorted((checkout / "internal/sc").glob("*_test.go")):
            names = re.findall(r"(?m)^func (Test\w+)\(", path.read_text())
            if any(pattern.search(name) for name in names):
                roots.append(path)
                with self.subTest(race_input=path.name):
                    self.assertIn("race", scope.classify([str(path.relative_to(checkout))]))
        self.assertTrue(roots, "race consumer must select actual tests")
        self.assertIn(checkout / "internal/sc/profile_test.go", roots)
        self.assertIn("race", scope.classify(["internal/sc/activation_journal_fixtures_test.go"]))
        self.assertIn("race", scope.classify(["internal/sc/isolated_subprocess_test.go"]))
        # Check the actual consumer wiring and ensure CLI smoke does not
        # implicitly depend on the full internal-package/race selection.
        self.assertIn("      cli_smoke: ${{ steps.select.outputs.cli_smoke }}", workflow)
        smoke = workflow.split("      - name: Native CLI preflight and drift smoke\n", 1)[1]
        self.assertEqual(smoke.splitlines()[0].strip(),
                         "if: needs.scope.outputs.go == 'true' || needs.scope.outputs.cli_smoke == 'true'")
        main = scope.classify(["cmd/server-connect/main.go"])
        self.assertIn("cli_smoke", main)
        self.assertFalse({"go", "go_internal", "race"} & main)
        self.assertEqual(scope.classify(["cmd/server-connect/main_test.go"]), {"go_cmd"})

    def test_explicit_full_qualification(self):
        output = subprocess.check_output(
            ["python3", str(Path(scope.__file__).resolve()), "--full"], text=True)
        self.assertEqual(set(output.splitlines()),
                         {f"{lane}=true" for lane in scope.LANES | {"candidate"}})


if __name__ == "__main__":
    unittest.main()
