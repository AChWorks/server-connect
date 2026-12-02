#!/usr/bin/env python3
"""Select QA lanes from the exact effective Git diff, not a truncated API list.

Only known non-runtime inputs can skip a lane. Unknown inputs, policy changes
and explicit manual qualification select all lanes. Trusted installed-host CI reads this classifier from the exact base revision.
"""
import argparse
import subprocess

LANES = frozenset(("go", "go_cmd", "go_internal", "race", "terminal",
                   "package", "bootstrap", "online", "field", "policy",
                   "fixtures", "installed"))
DOCS = {"README.md", "AGENTS.md"}
FIELD = {
    "field-selected-tun-netns.sh", "field-udp-dns-wire.py",
    "test-field-netns-recovery.py", "test-field-udp-dns-wire.py",
    "vm-foreign-reply-witness.py", "test-vm-foreign-reply-witness.py",
    "native-reply-mark-netns.sh", "native-startup-concurrent-syn.py",
    "native-stop-concurrent-syn.py",
}
FIELD_ARCHIVE = {"host-debian12-proxy-lifecycle.py", "test-debian12-proxy-lifecycle.py"}
POLICY_TESTS = {"scripts/qa/test-ci-scope.py", "scripts/qa/test-installed-workflow-policy.py"}
# Actual guest tests (and their shared nativeAdmissionFixture) used by
# test-installed-host.sh / host-native-docker-recovery.sh.
GUEST_GO_TESTS = {
    "smart_native_recovery_linux_test.go",
    "smart_tun_native_nft_native_linux_test.go",
    "smart_native_lifecycle_linux_test.go",
}
# Current unprivileged internal tests do not drive the guest. New test
# files are conservatively guest-relevant until their role is known.
UNIT_GO_TESTS = {
    "activation_journal_fixtures_test.go", "activation_journal_remediation_test.go",
    "activation_journal_special_file_test.go", "activation_journal_status_test.go",
    "activation_journal_test.go", "apt_binary_test.go",
    "apt_native_methods_integration_test.go", "apt_test.go", "chocolate_iran_geo_test.go",
    "connect_observation_test.go", "host_drift_test.go", "host_firewall_preflight_test.go",
    "host_preflight_test.go", "http_probe_classification_test.go", "http_probe_test.go",
    "installer_target_test.go", "integration_test.go", "iran_geo_snapshot_test.go",
    "isolated_subprocess_test.go", "path_diagnostic_identity_test.go",
    "path_diagnostics_remediation_test.go", "path_diagnostics_test.go", "profile_test.go",
    "selective_guard_recovery_dispatch_test.go", "selective_guard_route_trial_test.go",
    "selective_guard_trial_test.go", "selective_intent_remediation_test.go",
    "selective_intent_test.go", "selective_kernel_policy_test.go",
    "selective_native_dstlen_test.go", "selective_plan_test.go",
    "smart_native_confirmation_linux_test.go", "smart_native_health_linux_test.go",
    "smart_native_health_policy_linux_test.go", "smart_native_idle_reconcile_linux_test.go",
    "smart_native_policy_preview_test.go", "smart_native_policy_test.go",
    "smart_native_reply_guard_linux_test.go", "smart_native_reply_tcp_linux_test.go",
    "smart_native_restart_linux_test.go", "smart_native_startup_linux_test.go",
    "smart_routing_registry_regression_test.go", "smart_routing_rules_test.go",
    "smart_tun_health_evidence_test.go", "smart_tun_health_https_test.go",
    "systemctl_trust_test.go", "underlay_dns_test.go", "underlay_policy_test.go",
    "underlay_resolver_test.go", "underlay_tcp_test.go",
}
FIXTURE_TESTS = {
    "test-activation-boot-guard.py", "test-activation-guard-inspect.py",
    "test-docker-owned-cleanup.sh", "test-host-apt-only.sh",
    "test-host-coexistence.sh", "test-host-qa-assertions.sh",
    "test-installer-rollback-backups.sh", "test-tun-dns-wire.py",
    "test-tun-ipv6-wire.py", "test-tun-native-apps.py", "test-tun-payload-wire.py",
    "test-tun-wp-check.py", "test-wp-fcgi-check.py", "test-wp-proxy-prepend.py",
}
INSTALLED_FIXTURES = {
    "Dockerfile.host-systemd", "Dockerfile.online-minimal-systemd",
    "activation-boot-guard.py", "activation-guard-inspect.py", "apt-disabled-trace.py",
    "docker-owned-cleanup.sh", "host-activation-guard.sh", "host-apt-only.sh",
    "host-bundle-target-refusal.sh", "host-coexistence.sh", "host-installed-native-connect.sh",
    "host-native-dns-policy.sh", "host-native-docker-recovery.sh", "host-proxy-only.sh",
    "host-qa-assertions.sh", "host-tun-path.sh", "host-wordpress-fpm.sh",
    "make-update-fixtures.sh", "signed-first-interruption.py", "test-activation-boot-qa.sh",
    "test-installed-host.sh", "test-online-minimal-host.sh", "test-real-rollback-failure.sh",
    "tun-dns-client.py", "tun-dns-peer.py", "tun-ipv6-wire.py", "tun-native-apps.py",
    "tun-payload-wire.py", "tun-sni-client.py", "tun-wordpress-fpm.sh", "tun-wp-check.py",
    "tun_config_generator.go", "wp-fcgi-check.py", "wp-nonce-origin.py", "wp-proxy-prepend.py",
}



def classify(paths):
    selected = set()
    for path in paths:
        if path in DOCS or (path.startswith("docs/") and path.endswith(".md")):
            continue
        if path in POLICY_TESTS:
            selected.add("policy")
            continue
        if path == ".github/workflows/installed-host-qa.yml":
            selected.update(("policy", "installed"))
            continue
        if path == ".github/workflows/ci.yml":
            selected.update(LANES - {"installed"})
            continue
        if path == "scripts/qa/ci-scope.py" or path.startswith(".github/workflows/"):
            return LANES
        if path in {"go.mod", "go.sum", ".gitattributes", ".gitignore"} or path.startswith("vendor/"):
            return LANES
        if path.startswith("cmd/server-connect/") or path.startswith("internal/sc/"):
            if path.endswith("_test.go"):
                if path.startswith("cmd/server-connect/"):
                    selected.add("go_cmd")
                else:
                    selected.add("go_internal")
                    name = path.removeprefix("internal/sc/")
                    if name in GUEST_GO_TESTS or name not in UNIT_GO_TESTS:
                        selected.add("installed")
                    if name.startswith("activation_journal") or name == "isolated_subprocess_test.go":
                        selected.add("race")
                continue
            if path.endswith(".go"):
                if path.startswith("cmd/server-connect/"):
                    selected.add("go_cmd")
                else:
                    selected.add("go")
                selected.update(("terminal", "installed"))
                # main.go owns version/JSON entrypoints used in archive proofs.
                if path == "cmd/server-connect/main.go":
                    selected.add("package")
                continue
            if path.startswith("internal/sc/data/"):
                selected.update(("go", "package", "installed"))
                continue
            # Fixtures and embedded inputs cannot be presumed test-only.
            return LANES
        if path.startswith("bundle/") or path.startswith("third_party/") or path == "LICENSE":
            selected.update(("package", "installed"))
            continue
        if path in {"scripts/package.sh", "scripts/make-release-index.py",
                    "scripts/qa/test-package-clean-checkout.sh", "scripts/qa/test-package-targets.py",
                    "scripts/qa/test-installed-release-provenance.py"}:
            selected.add("package")
            if path == "scripts/package.sh":
                selected.add("installed")
            continue
        if path in {"scripts/bootstrap-online.sh", "scripts/release-auth.py",
                    "scripts/test_bootstrap_online.py"}:
            selected.add("bootstrap")
            if path == "scripts/bootstrap-online.sh":
                selected.update(("online", "terminal", "package", "installed"))
            elif path == "scripts/release-auth.py":
                selected.update(("package", "installed"))
            continue
        if path.startswith("scripts/qa/"):
            name = path.removeprefix("scripts/qa/")
            if name in FIELD:
                selected.add("field")
                continue
            if name in FIELD_ARCHIVE:
                selected.add("package")
                continue
            if name == "test-terminal-ux.py":
                selected.add("terminal")
                continue
            if name in FIXTURE_TESTS:
                selected.add("fixtures")
                continue
            if name in INSTALLED_FIXTURES:
                selected.add("installed")
                # A public fork is not admitted to the installed-host job;
                # the unprivileged fixture lane is its available feedback.
                continue
            if name == "generate-iran-dbip-lite-snapshot.py":
                selected.add("field")
                continue
            # Unknown QA inputs may feed actual runtime or installed fixtures.
            return LANES
        return LANES
    return frozenset(selected)


def changed_paths(base, candidate):
    raw = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, candidate, "--"]
    )
    return [name.decode("utf-8", "surrogateescape") for name in raw.split(b"\0") if name]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base")
    parser.add_argument("--candidate", default="HEAD")
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    if not args.full and not args.base:
        parser.error("--base is required unless --full")
    lanes = LANES if args.full else classify(changed_paths(args.base, args.candidate))
    for lane in sorted(LANES):
        print(f"{lane}={'true' if lane in lanes else 'false'}")
    print(f"candidate={'true' if lanes - {'installed', 'online', 'policy', 'fixtures'} else 'false'}")


if __name__ == "__main__":
    main()
