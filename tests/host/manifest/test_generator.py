#!/usr/bin/env python3
# test_generator.py
#
# Copyright (C) 2026 wolfSSL Inc.
#
# This file is part of wolfTrust.
#
# wolfTrust is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfTrust is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, see <https://www.gnu.org/licenses/>.

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest


TEST_DIR = Path(__file__).resolve().parent
ROOT = TEST_DIR.parents[2]
GENERATOR = ROOT / "tools" / "manifest" / "generate.py"
FIXTURE = TEST_DIR / "fixtures" / "level3.json"
def render_h5_manifest():
    """The STM32H563 production manifest with every partition (WT_FWU=1),
    rendered from the shared template under the port's layout configuration,
    as the build renders it."""
    cflags = subprocess.run(
        ["make", "-s", "--no-print-directory", "-C", str(ROOT),
         "TARGET=stm32h563", "WT_FWU=1", "print-layout-cflags"],
        check=True, capture_output=True, text=True).stdout.strip()
    output = Path(tempfile.mkdtemp(prefix="wt-h5-manifest-")) / "manifest.json"
    subprocess.run(
        [sys.executable, str(ROOT / "tools" / "manifest" / "render.py"),
         "--cc", os.environ.get("CC", "cc"), "--cflags", cflags,
         "--output", str(output), str(ROOT / "manifest" / "base.json")],
        check=True)
    return output


H5_MANIFEST = render_h5_manifest()


class GeneratorTest(unittest.TestCase):
    def run_generator(self, source, output, supported_features="0x5",
                      extra=()):
        return subprocess.run(
            [sys.executable, str(GENERATOR), str(source), str(output),
             "--supported-features", supported_features,
             "--address-bits", "32", "--unchecked"] + list(extra),
            check=False, capture_output=True, text=True)

    def compile_generated(self, output, executable, defines=(),
                          main=TEST_DIR / "generated_main.c"):
        command = shlex.split(os.environ.get("CC", "cc"))
        command.extend(defines)
        command.extend([
            "-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic",
            "-I" + str(ROOT / "include"), "-I" + str(output),
            str(ROOT / "src" / "domain.c"),
            str(ROOT / "src" / "manifest.c"),
            str(output / "wolftrust_manifest_generated.c"),
            str(main), "-o", str(executable),
        ])
        return subprocess.run(command, check=False, capture_output=True,
                              text=True)

    def test_output_is_deterministic(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "first"
            second = root / "second"

            self.assertEqual(self.run_generator(FIXTURE, first).returncode, 0)
            self.assertEqual(self.run_generator(FIXTURE, second).returncode, 0)
            for name in ("wolftrust_manifest_generated.c",
                         "wolftrust_manifest_generated.h"):
                self.assertEqual((first / name).read_bytes(),
                                 (second / name).read_bytes())
            for name in ("pid.h", "sid.h", "partition_alpha.h",
                         "partition_beta.h"):
                self.assertEqual((first / "psa_manifest" / name).read_bytes(),
                                 (second / "psa_manifest" / name).read_bytes())

    def test_checked_mode_needs_every_check_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run(
                [sys.executable, str(GENERATOR), str(FIXTURE),
                 str(Path(temporary) / "output"), "--supported-features",
                 "0x5", "--address-bits", "32"],
                check=False, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            for name in ("the platform options", "--ffm-max-partitions",
                         "--ffm-max-services", "--stack", "--spm-private"):
                self.assertIn(name, result.stderr)
            self.assertFalse((Path(temporary) / "output").exists())

    def test_unchecked_manifest_never_builds_a_target_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            self.assertEqual(self.run_generator(FIXTURE, output).returncode, 0)
            command = shlex.split(os.environ.get("CC", "cc")) + [
                "-std=c99", "-fsyntax-only", "-DWT_TARGET_BUILD=1",
                "-I" + str(ROOT / "include"), "-I" + str(output),
                str(output / "wolftrust_manifest_generated.c")]
            for extra in ([], ["-DWT_MANIFEST_RUNTIME_CHECK=1"]):
                refused = subprocess.run(command + extra, check=False,
                                         capture_output=True, text=True)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("--unchecked is for host tests", refused.stderr)
            host = [a for a in command if a != "-DWT_TARGET_BUILD=1"]
            accepted = subprocess.run(host, check=False, capture_output=True,
                                      text=True)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)

    def test_duplicate_key_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "duplicate.json"
            source.write_text('{"format_version":1,"format_version":1}',
                              encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("duplicate JSON key", result.stderr)

    def test_missing_required_field_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "missing.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            del manifest["domains"][0]["restart_policy"]
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("restart_policy is required", result.stderr)

    def test_unknown_field_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "unknown.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["domains"][0]["priviledged"] = True
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unknown field priviledged", result.stderr)

    def test_policy_failure_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "overlap.json"
            output = root / "output"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["domains"][1]["memory_resources"][0]["base"] = 4096
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, output)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("overlap", result.stderr)
            self.assertFalse(output.exists())

    def test_level3_refuses_writable_sharing_between_partitions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "shared.json"
            output = root / "output"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["profile_capabilities"][
                "max_memory_resources_per_domain"] = 3
            for domain in manifest["domains"][1:]:
                domain["memory_resources"].append({
                    "base": 0xD000, "size": 0x1000,
                    "attributes": 0x23, "share_id": 7})
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, output)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("isolation level 3 forbids a writable memory "
                          "resource shared between partitions",
                          result.stderr)
            self.assertFalse(output.exists())

            for domain in manifest["domains"][1:]:
                domain["memory_resources"][-1]["attributes"] = 0x21
            source.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_generator(source, output)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_address_width_is_enforced(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "wide.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["domains"][0]["entry_point"] = 0x100000000
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("supported range", result.stderr)

    def test_header_binds_manifest_symbols(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            self.assertEqual(self.run_generator(FIXTURE, output).returncode, 0)
            header = (output / "wolftrust_manifest_generated.h").read_text(
                encoding="utf-8")
            self.assertIn("WT_GENERATED_PARTITION_ALPHA_DOMAIN_ID 1U", header)
            self.assertIn("WT_GENERATED_SERVICE_ALPHA_SID 256U", header)
            self.assertIn("WT_GENERATED_SERVICE_BETA_HANDLE 1U", header)

    def test_standard_psa_manifest_headers(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            self.assertEqual(self.run_generator(FIXTURE, output).returncode, 0)
            include_dir = output / "psa_manifest"
            pid = (include_dir / "pid.h").read_text(encoding="utf-8")
            sid = (include_dir / "sid.h").read_text(encoding="utf-8")
            alpha = (include_dir / "partition_alpha.h").read_text(
                encoding="utf-8")
            beta = (include_dir / "partition_beta.h").read_text(
                encoding="utf-8")

            self.assertIn("#define PARTITION_ALPHA_ID 1", pid)
            self.assertIn("#define PARTITION_BETA_ID 2", pid)
            self.assertIn("#define SERVICE_ALPHA_SID 256U", sid)
            self.assertIn("#define SERVICE_BETA_VERSION 2U", sid)
            self.assertIn("#define SERVICE_ALPHA_SIGNAL 16U", alpha)
            self.assertIn("#define ALPHA_IRQ 32U", alpha)
            self.assertIn("#define ALPHA_IRQ_SIGNAL 32U", alpha)
            self.assertIn("#define SERVICE_BETA_SIGNAL 16U", beta)
            self.assertIn("#define BETA_IRQ 32U", beta)
            self.assertIn("#define BETA_IRQ_SIGNAL 32U", beta)
            print("PASS: WT-FFM-0004 generated PSA headers")

    def test_irq_macro_names_are_unique(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "irq.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            for name in ("BETA_IRQ_SIGNAL", "PARTITION_BETA_ID",
                         "PSA_MANIFEST_PARTITION_ALPHA_H",
                         "WT_GENERATED_PARTITION_ALPHA_DOMAIN_ID"):
                with self.subTest(name=name):
                    manifest["partitions"][0]["interrupts"][0]["signal_name"] = (
                        name)
                    source.write_text(json.dumps(manifest), encoding="utf-8")
                    result = self.run_generator(source, root / "output")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("generated symbol is duplicated",
                                  result.stderr)

    def test_partition_irq_requires_platform_route(self):
        manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
        manifest["partitions"][1]["interrupts"] = []
        manifest["domains"][2]["interrupt_resources"] = []
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "manifest.json"
            source.write_text(json.dumps(manifest), encoding="utf-8")
            for route in ("21", "22", "0xffffffff"):
                with self.subTest(route=route):
                    output = root / route
                    result = self.run_generator(source, output,
                        extra=("--ffm-routed-irq", route))
                    if route == "21":
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("interrupt is not routed", result.stderr)
                        self.assertFalse(output.exists())
                    self.assertFalse((root / "output").exists())

    def test_spm_tables_flatten_services_dependencies_and_irqs(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            result = self.run_generator(FIXTURE, output)
            self.assertEqual(result.returncode, 0, result.stderr)
            source = (output / "wolftrust_manifest_generated.c").read_text(
                encoding="utf-8")
            for line in (
                    "    { 0x100U, 1U, 0x10U, 0U, 0U, 1U, 1U },",
                    "    { 0x200U, 2U, 0x10U, 1U, 1U, 0U, 0U },",
                    "    { 1, 0x00000002U, 0x00000038U },",
                    "    { 2, 0x00000000U, 0x00000038U },",
                    "    { 21U, 32U, 0U },",
                    "    { 22U, 32U, 1U },",
                    "WT_STATIC_ASSERT(2U <= WT_SPM_TRANSFERS,",
                    "const uint8_t g_wt_spm_service_count = 2U;",
                    "const uint8_t g_wt_spm_irq_count = 2U;",
                    "    0x101U > PSA_FRAMEWORK_VERSION ? "
                    "PSA_FRAMEWORK_VERSION : 0x101U;"):
                self.assertIn(line, source)
            executable = Path(temporary) / "generated"
            result = self.compile_generated(output, executable)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = self.compile_generated(output, executable,
                                            ("-DWT_SPM_TRANSFERS=1U",))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("2U <= WT_SPM_TRANSFERS", result.stderr)
            print("PASS: SPM tables carry each service, the dependency bit "
                  "of every reachable service and every partition IRQ, and "
                  "a transfer pool shallower than the call chain fails")

    def test_excluded_partition_leaves_no_symbols(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "leaf.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["partitions"][0]["dependencies"] = []
            source.write_text(json.dumps(manifest), encoding="utf-8")
            whole = root / "whole"
            trimmed = root / "trimmed"
            self.assertEqual(self.run_generator(source, whole).returncode, 0)
            result = self.run_generator(
                source, trimmed, extra=("--exclude-partition", "PARTITION_BETA"))
            self.assertEqual(result.returncode, 0, result.stderr)
            pid = (trimmed / "psa_manifest" / "pid.h").read_text(encoding="utf-8")
            sid = (trimmed / "psa_manifest" / "sid.h").read_text(encoding="utf-8")
            self.assertIn("#define PARTITION_ALPHA_ID 1", pid)
            self.assertNotIn("PARTITION_BETA", pid)
            self.assertNotIn("SERVICE_BETA", sid)
            self.assertFalse((trimmed / "psa_manifest" /
                              "partition_beta.h").exists())
            reused = root / "reused"
            self.assertEqual(self.run_generator(source, reused).returncode, 0)
            self.assertTrue((reused / "psa_manifest" /
                             "partition_beta.h").exists())
            keep = reused / "psa_manifest" / "local.h"
            keep.write_text("/* not generated */\n", encoding="utf-8")
            result = self.run_generator(
                source, reused,
                extra=("--exclude-partition", "PARTITION_BETA"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((reused / "psa_manifest" /
                              "partition_beta.h").exists())
            self.assertTrue(keep.exists())
            del manifest["partitions"][1]
            manifest["domains"] = [domain for domain in manifest["domains"]
                                   if domain["id"] != 2]
            digest = hashlib.sha256(json.dumps(
                manifest, sort_keys=True,
                separators=(",", ":")).encode("utf-8")).hexdigest()
            lean_c = (trimmed / "wolftrust_manifest_generated.c").read_text(
                encoding="utf-8")
            full_c = (whole / "wolftrust_manifest_generated.c").read_text(
                encoding="utf-8")
            self.assertIn("SHA-256: " + digest, lean_c)
            self.assertNotIn("SHA-256: " + digest, full_c)
            print("PASS: WT-FFM-0004 excluded partition leaves no domain, "
                  "SID or PID and the digest covers the filtered manifest")

    def test_excluding_a_dependency_or_unknown_partition_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, message in (
                    ("PARTITION_BETA", "depends on excluded PARTITION_BETA"),
                    ("PARTITION_GAMMA",
                     "PARTITION_GAMMA is not in the manifest")):
                output = root / name
                result = self.run_generator(
                    FIXTURE, output, extra=("--exclude-partition", name))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse(output.exists())

    def test_dropped_dependency_leaves_the_partition_and_its_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            whole = root / "whole"
            dropped = root / "dropped"
            self.assertEqual(self.run_generator(FIXTURE, whole).returncode, 0)
            result = self.run_generator(
                FIXTURE, dropped,
                extra=("--drop-dependency", "PARTITION_ALPHA=SERVICE_BETA"))
            self.assertEqual(result.returncode, 0, result.stderr)
            full_c = (whole / "wolftrust_manifest_generated.c").read_text(
                encoding="utf-8")
            lean_c = (dropped / "wolftrust_manifest_generated.c").read_text(
                encoding="utf-8")
            self.assertIn("wt_generated_dependencies_0[1]", full_c)
            self.assertNotIn("wt_generated_dependencies_0", lean_c)
            self.assertEqual(lean_c.count(".dependency_count = 0U,"), 2)
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["partitions"][0]["dependencies"] = []
            digest = hashlib.sha256(json.dumps(
                manifest, sort_keys=True,
                separators=(",", ":")).encode("utf-8")).hexdigest()
            self.assertIn("SHA-256: " + digest, lean_c)
            self.assertIn("SERVICE_BETA", (dropped / "psa_manifest" /
                                           "sid.h").read_text(encoding="utf-8"))
            print("PASS: WT-FFM-0004 a dropped dependency keeps the service "
                  "and the digest covers the trimmed manifest")

    def test_dropped_dependency_lets_its_service_be_excluded(self):
        drop = ("--drop-dependency", "PARTITION_ALPHA=SERVICE_BETA")
        exclude = ("--exclude-partition", "PARTITION_BETA")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for index, extra in enumerate((drop + exclude, exclude + drop)):
                output = root / ("both%d" % index)
                result = self.run_generator(FIXTURE, output, extra=extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                pid = (output / "psa_manifest" / "pid.h").read_text(
                    encoding="utf-8")
                self.assertNotIn("PARTITION_BETA", pid)
        print("PASS: WT-FFM-0004 a dropped dependency lets the partition it "
              "named be excluded, in either flag order")

    def test_dropping_an_unknown_or_absent_dependency_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for value, message in (
                    ("PARTITION_BETA=SERVICE_ALPHA",
                     "PARTITION_BETA does not depend on SERVICE_ALPHA"),
                    ("PARTITION_ALPHA=SERVICE_ALPHA",
                     "PARTITION_ALPHA does not depend on SERVICE_ALPHA"),
                    ("PARTITION_GAMMA=SERVICE_BETA", "does not name a partition"),
                    ("PARTITION_ALPHA=SERVICE_GAMMA", "does not name a partition"),
                    ("PARTITION_ALPHA", "does not name a partition")):
                output = root / value.replace("=", "_")
                result = self.run_generator(
                    FIXTURE, output, extra=("--drop-dependency", value))
                self.assertNotEqual(result.returncode, 0, value)
                self.assertIn(message, result.stderr)
                self.assertFalse(output.exists())
            twice = root / "twice.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["partitions"][0]["dependencies"] *= 2
            twice.write_text(json.dumps(manifest), encoding="utf-8")
            output = root / "twice"
            result = self.run_generator(
                twice, output,
                extra=("--drop-dependency", "PARTITION_ALPHA=SERVICE_BETA"))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("exactly once", result.stderr)
            self.assertFalse(output.exists())
            print("PASS: WT-FFM-0004 a dependency the manifest lacks or "
                  "repeats is refused")

    def test_hmac_attestation_key_drops_the_crypto_dependency(self):
        drop = "--drop-dependency PARTITION_ATTEST=SERVICE_HSM"
        for flags, dropped in ((("WT_PROFILE=tiny",), True),
                               (("WT_ATTEST_KEY=hmac",), True),
                               (("WT_PROFILE=default",), False)):
            args = subprocess.run(
                ["make", "-s", "--no-print-directory", "-C", str(ROOT),
                 "TARGET=stm32h563",
                 "WT_LAYOUT_CPP=" + os.environ.get("CC", "cc")] + list(flags) +
                ["print-manifest-gen-args"],
                check=True, capture_output=True, text=True).stdout
            self.assertEqual(drop in " ".join(args.split()), dropped, flags)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "hmac"
            result = self.run_generator(
                H5_MANIFEST, output, supported_features="0x7",
                extra=tuple(drop.split()))
            self.assertEqual(result.returncode, 0, result.stderr)
            source = (output / "wolftrust_manifest_generated.c").read_text(
                encoding="utf-8")
            attest = source[source.index('.name = "PARTITION_ATTEST"'):]
            attest = attest[:attest.index("},")]
            self.assertIn(".dependency_count = 0U,", attest)
        print("PASS: WT-FFM-0004 an HMAC attestation key leaves the "
              "attestation partition no crypto service dependency")

    def test_excluding_a_partition_outside_an_sp_domain_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "guest.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["partitions"][0]["dependencies"] = []
            for domain in manifest["domains"]:
                if domain["id"] == 2:
                    domain["domain_class"] = 2
            source.write_text(json.dumps(manifest), encoding="utf-8")
            output = root / "out"
            result = self.run_generator(
                source, output, extra=("--exclude-partition", "PARTITION_BETA"))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("PARTITION_BETA is not bound to a Secure Partition "
                          "domain", result.stderr)
            self.assertFalse(output.exists())
            print("PASS: WT-FFM-0004 excluding a partition never drops a "
                  "Non-secure domain")

    def test_partition_exclusions_ignore_flag_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pairs = (("PARTITION_ALPHA", "PARTITION_BETA"),
                     ("PARTITION_BETA", "PARTITION_ALPHA"))
            results = []
            for index, (first, second) in enumerate(pairs):
                results.append(self.run_generator(
                    FIXTURE, root / ("both%d" % index),
                    extra=("--exclude-partition", first,
                           "--exclude-partition", second)))
            self.assertEqual(results[0].returncode, results[1].returncode)
            self.assertEqual(results[0].stderr, results[1].stderr)
            for result in results:
                self.assertNotIn("depends on excluded", result.stderr)
            alone = self.run_generator(
                FIXTURE, root / "beta",
                extra=("--exclude-partition", "PARTITION_BETA"))
            self.assertNotEqual(alone.returncode, 0)
            self.assertIn("depends on excluded PARTITION_BETA", alone.stderr)
            print("PASS: WT-FFM-0004 combined partition exclusions do not "
                  "depend on flag order")

    def test_partition_stack_off_the_layout_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            domains = {d["id"]: d for d in manifest["domains"]}
            stacks = {}
            for part in manifest["partitions"]:
                domain = domains[part["domain_id"]]
                stacks[part["name"]] = "{}=0x{:X}:0x{:X}".format(
                    part["name"], domain["stack_base"], domain["stack_size"])
            alpha = domains[1]
            moved = "PARTITION_ALPHA=0x{:X}:0x{:X}".format(
                alpha["stack_base"] + 0x100, alpha["stack_size"])

            def run(name, *items):
                extra = []
                for item in items:
                    extra += ["--stack", item]
                return self.run_generator(FIXTURE, root / name,
                                          extra=tuple(extra))

            self.assertEqual(run("ok", *stacks.values()).returncode, 0)
            optional = run("optional", *stacks.values(),
                           "PARTITION_OPTIONAL=0x20000000:0x400")
            self.assertEqual(optional.returncode, 0, optional.stderr)
            cases = (
                ("moved", (moved, stacks["PARTITION_BETA"]),
                 "PARTITION_ALPHA stack"),
                ("missing", (stacks["PARTITION_ALPHA"],),
                 "PARTITION_BETA has no layout stack"),
                ("duplicate", (stacks["PARTITION_ALPHA"],
                               stacks["PARTITION_ALPHA"],
                               stacks["PARTITION_BETA"]),
                 "PARTITION_ALPHA has more than one layout stack"),
            )
            for index, item in enumerate(("PARTITION_ALPHA",
                                          "PARTITION_ALPHA=0x7800",
                                          "=0x7800:0x400",
                                          "PARTITION_ALPHA=base:0x400",
                                          "PARTITION_ALPHA=0x7800:size")):
                result = run("malformed%d" % index, item,
                             stacks["PARTITION_BETA"])
                self.assertNotEqual(result.returncode, 0, item)
                self.assertIn("is not NAME=BASE:SIZE", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
            for name, items, message in cases:
                result = run(name, *items)
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn(message, result.stderr)
                self.assertFalse((root / name).exists())
            print("PASS: WT-FFM-0011 a manifest stack off the linked layout, "
                  "a partition with no layout stack, and a duplicate mapping "
                  "stop generation")

    def test_sfn_zero_signal_is_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "sfn.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["features"] = 7
            manifest["partitions"][0]["model"] = 1
            manifest["partitions"][0]["framework_version"] = 0x101
            manifest["partitions"][0]["services"][0]["signal"] = 0
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output", "0x7")
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_unspecified_version_policy_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "policy.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["partitions"][0]["services"][0]["version_policy"] = 2
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("version policy", result.stderr)

    def test_framework_above_build_contract_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "framework.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["partitions"][0]["framework_version"] = 0x101
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = subprocess.run(
                [sys.executable, str(GENERATOR), str(source),
                 str(root / "output"),
                 "--supported-features", "0x5",
                 "--supported-framework-version", "0x100",
                 "--address-bits", "32", "--unchecked"],
                check=False, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("build contract", result.stderr)

    def test_unaligned_memory_resource_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "unaligned.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["domains"][1]["memory_resources"][0]["size"] += 8
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("granule", result.stderr)

    def test_reserved_vendor_sid_is_standard_only(self):
        for name, sid, accepted in (("SERVICE_ALPHA", 0x1006, False),
                                    ("SERVICE_ALPHA", 0xE000, False),
                                    ("SERVICE_ITS", 0x1004, False),
                                    ("SERVICE_ITS", 0x1003, True),
                                    ("SERVICE_ALPHA", 0xF001, True)):
            with self.subTest(name=name, sid=sid), \
                    tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "sid.json"
                manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
                manifest["partitions"][0]["services"][0]["name"] = name
                manifest["partitions"][0]["services"][0]["sid"] = sid
                source.write_text(json.dumps(manifest), encoding="utf-8")

                result = self.run_generator(source, root / "output")
                if accepted:
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("reserved vendor ID", result.stderr)

    def test_dependency_cycle_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "cycle.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["partitions"][1]["dependencies"] = [256]
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cycle", result.stderr)
            self.assertFalse((root / "output").exists())

    def test_domain_enum_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "domain.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["domains"][1]["domain_class"] = 99
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("domain class", result.stderr)

    def test_service_policy_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "service.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["partitions"][0]["services"][0]["connection_based"] = False
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("connection based", result.stderr)

    def test_entry_point_policy_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "entry.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["domains"][1]["entry_point"] = \
                manifest["domains"][1]["stack_base"]
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("entry point", result.stderr)

    def test_interrupt_ownership_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "interrupt.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["partitions"][0]["interrupts"][0]["interrupt"] += 1
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("partition interrupt", result.stderr)

    def run_generator_64(self, source, output, extra=()):
        return subprocess.run(
            [sys.executable, str(GENERATOR), str(source), str(output),
             "--supported-features", "0x5", "--address-bits", "64", *extra],
            check=False, capture_output=True, text=True)

    def test_64_bit_header_sizes_the_table_pool(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "pool.json"
            output = root / "output"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            domain = manifest["domains"][2]
            domain["memory_resources"][1].update(base=0x1FF000, size=0x2000)
            domain["stack_base"] = 0x1FF800
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator_64(source, output,
                                           ("--spm-table-pages", "4"))
            self.assertEqual(result.returncode, 0, result.stderr)
            header = (output / "wolftrust_manifest_generated.h").read_text(
                encoding="utf-8")
            self.assertIn("#define WT_GENERATED_TABLE_POOL_PAGES 14U", header)

    def test_64_bit_source_refuses_a_table_pool_below_the_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "pool.json"
            output = root / "output"
            source.write_text(json.dumps(self.ffa_manifest()), encoding="utf-8")

            result = self.run_generator_64(source, output,
                                           ("--spm-table-pages", "4"))
            self.assertEqual(result.returncode, 0, result.stderr)
            header = (output / "wolftrust_manifest_generated.h").read_text(
                encoding="utf-8")
            need = int(header.split("WT_GENERATED_TABLE_POOL_PAGES ")[1]
                       .split("U")[0])
            for defines, ok in ((("-DWT_SPM_TABLE_POOL_PAGES={}U".format(need),),
                                 True),
                                (("-DWT_SPM_TABLE_POOL_PAGES={}U".format(
                                    need - 1),), False),
                                ((), False)):
                compiled = self.compile_generated(output, root / "generated",
                                                  defines)
                if ok:
                    self.assertEqual(compiled.returncode, 0, compiled.stderr)
                else:
                    self.assertNotEqual(compiled.returncode, 0, defines)
                    self.assertIn("WT_GENERATED_TABLE_POOL_PAGES",
                                  compiled.stderr, defines)

    def test_32_bit_header_has_no_table_pool(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"
            self.assertEqual(self.run_generator(FIXTURE, output).returncode, 0)
            header = (output / "wolftrust_manifest_generated.h").read_text(
                encoding="utf-8")
            self.assertNotIn("TABLE_POOL", header)

    def ffa_manifest(self):
        manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
        entries = []
        for index, partition in enumerate(manifest["partitions"]):
            entries.append({
                "domain_id": partition["domain_id"],
                "ffa_version": "1.2",
                "uuids": ["b4b5671e-4a90-4fe1-b81f-fb13dae1dacb",
                          "01234567-0123-4567-89ab-0123456789ab"]
                if index == 0 else
                ["0f0e0d0c-0b0a-4908-8706-050403020100"],
                "execution_contexts": 1,
                "runtime_el": "S-EL0",
                "messaging": "none",
                "ns_interrupt_action": "signaled",
                "boot_info_register": "none",
            })
        manifest["ffa"] = {"partitions": entries}
        return manifest

    def test_ffa_section_emits_a_separate_partition_table(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "ffa.json"
            output = root / "output"
            source.write_text(json.dumps(self.ffa_manifest()), encoding="utf-8")

            result = self.run_generator_64(source, output)
            self.assertEqual(result.returncode, 0, result.stderr)
            generated = (output / "wolftrust_manifest_generated.c").read_text(
                encoding="utf-8")
            self.assertIn('#include "wolftrust/arch/aarch64/ffa_manifest.h"',
                          generated)
            self.assertIn("wt_generated_ffa_partitions[{}]".format(
                len(self.ffa_manifest()["ffa"]["partitions"])), generated)
            self.assertIn(".uuid_count = 2U", generated)
            self.assertIn("0xb4U, 0xb5U, 0x67U, 0x1eU", generated)
            self.assertIn(".messaging = 0U", generated)
            self.assertIn(".ffa_version = 65538U", generated)
            self.assertIn(".boot_info_register = 4294967295U", generated)
            self.assertIn("wt_generated_ffa_partitions_get(size_t* count)",
                          generated)
            compiled = self.compile_generated(
                output, root / "generated", ("-DWT_SPM_TABLE_POOL_PAGES=4096U",))
            self.assertEqual(compiled.returncode, 0, compiled.stderr)

    def test_64_bit_manifest_without_ffa_links_an_empty_table(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"
            main = root / "ffa_main.c"
            main.write_text(
                "#include \"wolftrust_manifest_generated.h\"\n"
                "#include \"wolftrust/arch/aarch64/ffa_manifest.h\"\n"
                "int main(void)\n"
                "{\n"
                "    size_t count = 1U;\n"
                "    const wt_ffa_partition_manifest_t* parts =\n"
                "        wt_generated_ffa_partitions_get(&count);\n"
                "    return ((parts != NULL) && (count == 0U)) ? 0 : 1;\n"
                "}\n", encoding="utf-8")
            self.assertEqual(self.run_generator_64(FIXTURE, output).returncode, 0)
            generated = (output / "wolftrust_manifest_generated.c").read_text(
                encoding="utf-8")
            self.assertIn("wt_generated_ffa_partitions_get(size_t* count)",
                          generated)
            compiled = self.compile_generated(
                output, root / "ffa_empty", ("-DWT_SPM_TABLE_POOL_PAGES=4096U",),
                main)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            ran = subprocess.run([str(root / "ffa_empty")], check=False)
            self.assertEqual(ran.returncode, 0)

    def test_32_bit_manifest_emits_no_ffa_symbols(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"
            self.assertEqual(self.run_generator(FIXTURE, output).returncode, 0)
            generated = (output / "wolftrust_manifest_generated.c").read_text(
                encoding="utf-8")
            self.assertNotIn("ffa", generated)

    def test_ffa_section_needs_a_64_bit_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "ffa32.json"
            source.write_text(json.dumps(self.ffa_manifest()), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--address-bits 64", result.stderr)

    def test_ffa_section_missing_a_partition_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "partial.json"
            output = root / "output"
            manifest = self.ffa_manifest()
            manifest["ffa"]["partitions"].pop()
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator_64(source, output)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("lacks an entry for partition domain", result.stderr)
            self.assertFalse(output.exists())

    def test_ffa_null_section_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "null.json"
            output = root / "output"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["ffa"] = None
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator_64(source, output)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("manifest.ffa", result.stderr)
            self.assertFalse(output.exists())

    def test_ffa_policy_is_rejected_before_output(self):
        cases = (
            ("uuids", ["B4B5671E-4A90-4FE1-B81F-FB13DAE1DACB"], "canonical"),
            ("uuids", [], "1 to 4 UUIDs"),
            ("domain_id", 250, "unknown domain"),
            ("execution_contexts", 2, "one execution context"),
            ("ffa_version", "1.1", "ffa_version must be 1.2"),
            ("ffa_version", 0x10002, "ffa_version must be"),
            ("runtime_el", "EL2", "runtime_el"),
            ("runtime_el", "S-EL1", "runtime_el must be S-EL0"),
            ("messaging", "smoke", "messaging"),
            ("messaging", "indirect", "messaging must be none"),
            ("messaging", "direct", "messaging must be none"),
            ("ns_interrupt_action", "drop", "ns_interrupt_action"),
            ("ns_interrupt_action", "queued", "must be signaled"),
            ("boot_info_register", 4, "boot_info_register"),
            ("boot_info_register", "x0", "boot_info_register must be none"),
        )
        for field, value, message in cases:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "bad.json"
                output = root / "output"
                manifest = self.ffa_manifest()
                manifest["ffa"]["partitions"][0][field] = value
                source.write_text(json.dumps(manifest), encoding="utf-8")

                result = self.run_generator_64(source, output)
                self.assertNotEqual(result.returncode, 0, field)
                self.assertIn(message, result.stderr, field)
                self.assertFalse(output.exists(), field)

    def assert_rejected(self, manifest, message):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "manifest.json"
            source.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(message, result.stderr)
            self.assertFalse((root / "output").exists())

    def test_partition_peripheral_is_rejected(self):
        # WT-FFM-0068: with or without DEVICE, shared or not.
        for attributes, share_id, message in (
                (0x03, 0, "does not assign"),
                (0x0B, 0, "does not assign"),
                (0x2B, 5, "cannot be shared")):
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["profile_capabilities"][
                "max_memory_resources_per_domain"] = 3
            manifest["domains"][1]["memory_resources"].append({
                "base": 0x40004800, "size": 0x400,
                "attributes": attributes, "share_id": share_id})
            self.assert_rejected(manifest, message)

    def test_overlapping_partition_memory_is_rejected(self):
        manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
        manifest["profile_capabilities"]["max_memory_resources_per_domain"] = 3
        manifest["domains"][2]["memory_resources"].append({
            "base": 0x7000, "size": 0x400, "attributes": 0x03,
            "share_id": 0})
        self.assert_rejected(manifest, "overlap")

    def test_duplicate_partition_interrupt_is_rejected(self):
        manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
        manifest["domains"][2]["interrupt_resources"][0]["interrupt"] = 21
        manifest["partitions"][1]["interrupts"][0]["interrupt"] = 21
        self.assert_rejected(manifest, "multiply owned")

    def test_partition_interrupt_beyond_vector_table_is_rejected(self):
        manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
        manifest["domains"][1]["interrupt_resources"][0]["interrupt"] = 64
        manifest["partitions"][0]["interrupts"][0]["interrupt"] = 64
        self.assert_rejected(manifest, "beyond the Secure vector table")

    def test_isolation_levels_1_and_2_are_rejected(self):
        for level in (1, 2):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "level.json"
                manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
                manifest["isolation_profile"] = level
                source.write_text(json.dumps(manifest), encoding="utf-8")

                result = self.run_generator(source, root / "output")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("isolation levels 1 and 2 are not implemented",
                              result.stderr)
                self.assertFalse((root / "output").exists())

    def test_privileged_secure_partition_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "privileged.json"
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["domains"][1]["privilege_state"] = 0
            source.write_text(json.dumps(manifest), encoding="utf-8")

            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Secure Partitions must be unprivileged",
                          result.stderr)
            self.assertFalse((root / "output").exists())


# Runs the boot-time checks this build-time generator replaces, on a manifest
# the generator itself would refuse to emit.

    def test_spm_private_overlap_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def run(name, *ranges):
                extra = []
                for item in ranges:
                    extra += ["--spm-private", item]
                return self.run_generator(FIXTURE, root / name,
                                          extra=tuple(extra))

            self.assertEqual(run("clear", "0x20000:0x1000").returncode, 0)
            guest = run("guest", "0x3000:0x20")
            self.assertEqual(guest.returncode, 0, guest.stderr)
            for name, item in (("stack", "0x7800:0x20"),
                               ("edge", "0x6000:0x1001"),
                               ("second", "0x20000:0x1000")):
                extra = (item,) if name != "second" else (item, "0xB000:0x20")
                result = run(name, *extra)
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("overlaps SPM-private RAM", result.stderr)
                self.assertFalse((root / name).exists())
            for index, item in enumerate(("0x7000", "x:0x20", "0x7000:y",
                                          "0x7000:0", ":0x20")):
                result = run("malformed%d" % index, item)
                self.assertNotEqual(result.returncode, 0, item)
                self.assertIn("is not BASE:SIZE", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
            print("PASS: WT-FFM-0011 a Secure Partition resource inside "
                  "SPM-private RAM stops generation")

    def test_second_restart_clear_band_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["profile_capabilities"][
                "max_memory_resources_per_domain"] = 4
            band = {"base": 0xD000, "size": 0x400, "attributes": 0x13,
                    "share_id": 0}
            manifest["domains"][1]["memory_resources"].append(band)
            one = root / "one.json"
            one.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_generator(one, root / "one-out")
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest["domains"][1]["memory_resources"].append(
                dict(band, base=0xE000))
            two = root / "two.json"
            two.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_generator(two, root / "two-out")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("more than one restart-clear data band",
                          result.stderr)
            self.assertFalse((root / "two-out").exists())
            print("PASS: WT-SYS-0008 a Secure Partition with two restart-clear "
                  "data bands stops generation")

    def test_partition_restart_limit_beyond_16_bits_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["domains"][1]["restart_policy"]["restart_limit"] = 0xFFFF
            edge = root / "edge.json"
            edge.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_generator(edge, root / "edge-out")
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest["domains"][1]["restart_policy"]["restart_limit"] = 0x10000
            over = root / "over.json"
            over.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_generator(over, root / "over-out")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("restart limit exceeds 65535", result.stderr)
            self.assertFalse((root / "over-out").exists())
            print("PASS: WT-SYS-0008 a Secure Partition restart limit "
                  "beyond 16 bits stops generation")

    def test_two_regions_holding_the_stack_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
            manifest["profile_capabilities"][
                "max_memory_resources_per_domain"] = 3
            manifest["domains"][1]["memory_resources"].append(
                {"base": 0x7800, "size": 0x400, "attributes": 0x03,
                 "share_id": 0})
            source = root / "stack.json"
            source.write_text(json.dumps(manifest), encoding="utf-8")
            result = self.run_generator(source, root / "output")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("overlap", result.stderr)
            print("PASS: WT-FFM-0011 exactly one private resource holds a "
                  "partition's stack")


RUNTIME_HARNESS = r"""
#include "wolftrust_manifest_generated.h"
#include "wolftrust/partition.h"
#include "spm_tables.h"

#include <stdio.h>
#include <string.h>

static wt_spm_service_t services[WT_SPM_MAX_SERVICES];
static wt_spm_sp_ipc_t sps[WT_SPM_MAX_SPS];
static wt_spm_irq_t irqs[WT_SPM_MAX_SERVICES];

int main(void)
{
    const wt_system_manifest_t* manifest = wt_generated_manifest_get();
    wt_profile_capabilities_t platform = { TP_CAPS, TP_DOMAINS, TP_MEMORY,
                                           TP_IRQS };
    wt_guest_config_t config;
    wt_spm_tables_t tables;
    size_t i;
    int binding = 0;

    (void)memset(&config, 0, sizeof(config));
    (void)memset(&tables, 0, sizeof(tables));
    tables.services = services;
    tables.sps = sps;
    tables.irqs = irqs;
    tables.irq_cap = WT_SPM_MAX_SERVICES;
    config.vector_table = 0x1000U;
    config.memory_region_count = 1U;
    config.port.required_capabilities = TP_PORT;
    config.port.provided_capabilities = TP_PORT;
    config.port.vector_read_address = 0x2000U;
    for (i = 0U; i < manifest->domain_count; i++) {
        if (manifest->domains[i].domain_class ==
                WT_DOMAIN_CLASS_NONSECURE_APPLICATION &&
                binding == 0) {
            binding = wt_partition_validate_port_binding(&config,
                &manifest->domains[i]);
        }
    }
    (void)printf("%d %d %d %d\n",
                 wt_manifest_validate(manifest, TP_FEATURES, &platform),
                 wt_spm_tables_derive(manifest, &tables),
                 wt_partition_validate_profile(&platform, TP_PORT), binding);
    return 0;
}
"""


def load_generator():
    spec = importlib.util.spec_from_file_location("wt_generate", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def h5_platform():
    return {"capabilities": 0x7F, "max_domains": 11,
            "max_memory_resources_per_domain": 3,
            "max_interrupts_per_domain": 1, "port_capabilities": 0x7}


def fixture_platform():
    return {"capabilities": 0x7F, "max_domains": 3,
            "max_memory_resources_per_domain": 2,
            "max_interrupts_per_domain": 1, "port_capabilities": 0x7}


def ffm_fixture():
    """level3.json reduced to what the FF-M 1.0 runtime activates."""
    manifest = json.loads(FIXTURE.read_text(encoding="utf-8"))
    manifest["partitions"][1]["framework_version"] = 0x100
    manifest["partitions"][1]["services"][0]["connection_based"] = True
    manifest["partitions"][1]["services"][0]["stateless_handle_index"] = 0
    return manifest


class BuildTimeParityTest(unittest.TestCase):
    """Every manifest the boot-time checks reject must fail the build."""

    @classmethod
    def setUpClass(cls):
        cls.generator = load_generator()
        cls.temporary = tempfile.TemporaryDirectory()
        cls.objects = []
        work = Path(cls.temporary.name)
        command = shlex.split(os.environ.get("CC", "cc"))
        support = ROOT / "tests" / "host" / "support"
        for source in (ROOT / "src" / "domain.c", ROOT / "src" / "manifest.c",
                       ROOT / "src" / "partition.c", support / "spm_tables.c",
                       ROOT / "src" / "ffm_domain.c"):
            obj = work / (source.stem + ".o")
            subprocess.run(command + ["-std=c99", "-c",
                                      "-DWT_MANIFEST_RUNTIME_CHECK=1",
                                      "-I" + str(ROOT / "include"),
                                      "-I" + str(support),
                                      str(source), "-o", str(obj)],
                           check=True)
            cls.objects.append(str(obj))
        (work / "harness.c").write_text(RUNTIME_HARNESS, encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def generator_args(self, platform, features, framework, ffm):
        args = ["--supported-features", hex(features),
                "--supported-framework-version", hex(framework),
                "--address-bits", "32",
                "--platform-capabilities", hex(platform["capabilities"]),
                "--platform-max-domains", str(platform["max_domains"]),
                "--platform-max-memory-resources",
                str(platform["max_memory_resources_per_domain"]),
                "--platform-max-interrupts",
                str(platform["max_interrupts_per_domain"]),
                "--port-capabilities", hex(platform["port_capabilities"]),
                "--unchecked"]
        if ffm:
            args += ["--ffm-max-partitions", "9", "--ffm-max-services", "20",
                     "--ffm-ipc-only"]
        return args

    def build_time(self, manifest, platform, features, framework=0x100,
                   ffm=True, extra=()):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "manifest.json"
            source.write_text(json.dumps(manifest), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(GENERATOR), str(source),
                 str(Path(temporary) / "output")] +
                self.generator_args(platform, features, framework, ffm) +
                list(extra), check=False, capture_output=True, text=True)

    def boot_time(self, manifest, platform, features):
        """Return the boot-time verdicts: validator, FF-M, profile, binding."""
        work = Path(self.temporary.name) / "case"
        work.mkdir(exist_ok=True)
        digest = hashlib.sha256(json.dumps(manifest).encode()).digest()
        (work / "wolftrust_manifest_generated.c").write_text(
            self.generator.generate_source(manifest, digest), encoding="utf-8")
        (work / "wolftrust_manifest_generated.h").write_text(
            self.generator.generate_header(manifest), encoding="utf-8")
        executable = work / "boot_time"
        command = shlex.split(os.environ.get("CC", "cc"))
        command += ["-std=c99", "-DWT_MANIFEST_RUNTIME_CHECK=1",
                    "-DTP_CAPS={}U".format(platform["capabilities"]),
                    "-DTP_DOMAINS={}U".format(platform["max_domains"]),
                    "-DTP_MEMORY={}U".format(
                        platform["max_memory_resources_per_domain"]),
                    "-DTP_IRQS={}U".format(
                        platform["max_interrupts_per_domain"]),
                    "-DTP_PORT={}U".format(platform["port_capabilities"]),
                    "-DTP_FEATURES={}U".format(features),
                    "-I" + str(ROOT / "include"), "-I" + str(work),
                    "-I" + str(ROOT / "tests" / "host" / "support"),
                    str(work / "wolftrust_manifest_generated.c"),
                    str(Path(self.temporary.name) / "harness.c"),
                    "-o", str(executable)] + self.objects
        subprocess.run(command, check=True)
        result = subprocess.run([str(executable)], check=True,
                                capture_output=True, text=True)
        return [int(value) for value in result.stdout.split()]

    def assert_parity(self, manifest, platform, features, message,
                      framework=0x100):
        verdicts = self.boot_time(manifest, platform, features)
        self.assertTrue(any(verdicts), "boot time accepted: " + message)
        result = self.build_time(manifest, platform, features, framework)
        self.assertNotEqual(result.returncode, 0, message)
        self.assertIn(message, result.stderr)

    def test_baselines_pass_both(self):
        for manifest, platform, features in (
                (ffm_fixture(), fixture_platform(), 0x5),
                (json.loads(H5_MANIFEST.read_text(encoding="utf-8")),
                 h5_platform(), 0x1)):
            self.assertEqual(self.boot_time(manifest, platform, features),
                             [0, 0, 0, 0])
            result = self.build_time(manifest, platform, features)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_unbindable_dependency_is_rejected(self):
        for dependency, message in ((0x3000, "dependency is unresolved"),
                                    (0x100, "depends on its own service")):
            manifest = ffm_fixture()
            manifest["partitions"][0]["dependencies"] = [dependency]
            self.assert_parity(manifest, fixture_platform(), 0x5, message)

    def test_build_without_ipc_feature_is_rejected(self):
        manifest = ffm_fixture()
        manifest["features"] = 1
        self.assert_parity(manifest, fixture_platform(), 0x4,
                           "must support the IPC feature")

    def test_profile_beyond_platform_is_rejected(self):
        for field, value in (("capabilities", 0x3F), ("max_domains", 2),
                             ("max_memory_resources_per_domain", 1),
                             ("max_interrupts_per_domain", 0)):
            platform = fixture_platform()
            platform[field] = value
            # A narrower platform must still pass the domain set itself.
            manifest = ffm_fixture()
            if field == "max_domains":
                manifest["domains"] = manifest["domains"][:2]
                manifest["partitions"] = manifest["partitions"][:1]
            if field == "max_memory_resources_per_domain":
                for domain in manifest["domains"]:
                    del domain["memory_resources"][1]
                    domain["stack_base"] = domain["memory_resources"][0][
                        "base"]
            if field == "max_interrupts_per_domain":
                for domain in manifest["domains"]:
                    domain["interrupt_resources"] = []
                for partition in manifest["partitions"]:
                    partition["interrupts"] = []
            self.assert_parity(manifest, platform, 0x5,
                               "profile capabilities exceed the platform")

    def test_platform_capability_mask_is_rejected(self):
        platform = fixture_platform()
        platform["capabilities"] = 0xFF
        self.assert_parity(ffm_fixture(), platform, 0x5,
                           "platform capability mask is invalid")

    def test_nonsecure_application_interrupt_is_rejected(self):
        manifest = json.loads(H5_MANIFEST.read_text(encoding="utf-8"))
        manifest["profile_capabilities"]["max_interrupts_per_domain"] = 1
        manifest["domains"][1]["interrupt_resources"] = [
            {"interrupt": 40, "attributes": 0, "share_id": 0}]
        self.assert_parity(manifest, h5_platform(), 0x1,
                           "Non-secure application cannot own interrupts")

    def test_interrupt_signal_named_after_partition_is_rejected(self):
        manifest = ffm_fixture()
        manifest["partitions"][0]["interrupts"][0]["signal_name"] = \
            "PARTITION_BETA"
        self.assert_parity(manifest, fixture_platform(), 0x5,
                           "interrupt signal name is a partition name")

    def test_sfn_partition_is_rejected_for_the_ffm_runtime(self):
        manifest = ffm_fixture()
        manifest["features"] = 7
        manifest["partitions"][1]["framework_version"] = 0x101
        manifest["partitions"][1]["model"] = 1
        manifest["partitions"][1]["services"][0]["signal"] = 0
        self.assert_parity(manifest, fixture_platform(), 0x7,
                           "schedules IPC partitions only", framework=0x101)

    def test_framework_above_runtime_is_rejected(self):
        manifest = ffm_fixture()
        manifest["partitions"][1]["framework_version"] = 0x101
        self.assert_parity(manifest, fixture_platform(), 0x5,
                           "exceeds the build contract")

    def test_ffm_runtime_counts_are_enforced(self):
        for option, message in (
                ("--ffm-max-partitions", "partition count exceeds"),
                ("--ffm-max-services", "service count exceeds")):
            result = self.build_time(ffm_fixture(), fixture_platform(), 0x5,
                                     extra=(option, "1"))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(message, result.stderr)

    def test_port_capabilities_bind_at_build_time(self):
        for port, message in (
                (0x1, "memory protection needs"),
                (0x3, "domain isolation needs a TrustZone filter"),
                (0x5, "guest MPU regions need"),
                (0xF, "port capability mask is invalid")):
            platform = h5_platform()
            platform["port_capabilities"] = port
            self.assert_parity(
                json.loads(H5_MANIFEST.read_text(encoding="utf-8")),
                platform, 0x1, message)

    def test_range_ending_at_the_address_space_top_is_rejected(self):
        # A 32-bit wt_range_end refuses size > UINTPTR_MAX - base; a 64-bit
        # host cannot show it, so only the generator side runs here.
        manifest = ffm_fixture()
        manifest["profile_capabilities"]["max_memory_resources_per_domain"] = 3
        manifest["domains"][0]["memory_resources"].append({
            "base": 0xFFFFF000, "size": 0x1000, "attributes": 1,
            "share_id": 0})
        platform = fixture_platform()
        platform["max_memory_resources_per_domain"] = 3
        result = self.build_time(manifest, platform, 0x5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside target address space", result.stderr)

    def test_platform_drift_fails_the_compile(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            base = self.generator_args(h5_platform(), 0x1, 0x100, True)
            for drift, accepted in ((None, True), ("12", False)):
                args = list(base)
                if drift is not None:
                    args[args.index("--platform-max-domains") + 1] = drift
                result = subprocess.run(
                    [sys.executable, str(GENERATOR), str(H5_MANIFEST),
                     str(output)] + args +
                    ["--platform-header", "platform_caps.h"],
                    check=False, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                command = shlex.split(os.environ.get("CC", "cc"))
                command += ["-std=c99", "-Wall", "-Wextra", "-Werror",
                            "-pedantic", "-fsyntax-only",
                            "-I" + str(ROOT / "include"), "-I" + str(output),
                            "-I" + str(ROOT / "port" / "stm32h563"),
                            "-I" + str(ROOT / "port" / "common" / "armv8m"),
                            "-I" + str(ROOT / "port" / "common"),
                            str(output / "wolftrust_manifest_generated.c")]
                compiled = subprocess.run(command, check=False,
                                          capture_output=True, text=True)
                self.assertEqual(compiled.returncode == 0, accepted,
                                 compiled.stderr)


if __name__ == "__main__":
    unittest.main()
