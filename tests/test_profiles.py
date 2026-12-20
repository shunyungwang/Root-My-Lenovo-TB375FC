#!/usr/bin/env python3
"""Profile format validation tests for Root My Lenovo.

Checks:
- the tb375fc profile contains every required key with valid values;
- the keys and required fields parsed by the App (Java), the 98260 C loader,
  the 99491 C loader and run.sh agree with each other and with the profile;
- the documented profile templates list every required key exactly once;
- the run.sh profile block behaves correctly for matching, missing, mismatched
  and unsupported profiles, exploits and symbol tables.

Run from the repository root:
    python tests/test_profiles.py
"""

import functools
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "app" / "assets"
PROFILE_PATH = ASSETS / "profiles" / "tb375fc-6.1.172.profile"
MAIN_ACTIVITY = ROOT / "app" / "src" / "com" / "shunyung" / "rootmylenovo" / "MainActivity.java"
KERNEL_PROFILE_H = ROOT / "src" / "kernel_profile.h"
LENOVO_PROFILE_H = ROOT / "poc" / "99491" / "src" / "lenovo_profile.h"
RUN_SH = ASSETS / "run.sh"
PROFILE_TEMPLATES = (
    ROOT / "docs" / "profile-template.profile",
    ROOT / "docs" / "profile-template.zh-TW.profile",
)

IDENTITY_KEYS = {
    "id", "device", "display_name", "release", "syms", "exploits",
    "verified_98260", "verified_99491",
}
JAVA_KEYS = IDENTITY_KEYS

C98260_OFFSET_KEYS = {
    "timer_site", "timer_low21", "task_site", "task_low21", "cred_low21",
    "selinux_state", "root_user", "init_user_ns", "init_groups",
    "init_ucounts", "timer_alloc", "cred_req", "cred_alloc", "cred_cap_eff",
}
C98260_REQUIRED = {"release"} | C98260_OFFSET_KEYS
C98260_ALIASES = {"label", "verified"}
C98260_KEYS = C98260_REQUIRED | {"display_name", "verified_98260"} | C98260_ALIASES

C99491_OPTIONAL_KEYS = {"addr_kdp_enable", "addr_creds_hash"}
C99491_OFFSET_KEYS = {
    "site_slide_input", "site_cred", "site_paranoid", "addr_selinux_state",
    "addr_kptr_restrict", "addr_kdp_enable", "addr_creds_hash",
    "input_dev_req", "input_dev_alloc", "cred_req", "cred_alloc",
    "signal_struct_size", "dev_evbit", "dev_swbit", "dev_swstate",
    "dev_num", "dev_max", "dev_vals", "cred_uid", "cred_euid", "cred_fsuid",
    "cred_cap_inh", "cred_cap_prm", "cred_cap_eff", "cred_cap_bset",
    "cred_cap_amb",
}
C99491_ALL_KEYS = {"release"} | C99491_OFFSET_KEYS
C99491_REQUIRED = C99491_ALL_KEYS - C99491_OPTIONAL_KEYS

RUN_SH_KEYS = {"release", "exploits", "syms"}

TEXT_KEYS = {"id", "device", "display_name", "release", "syms", "exploits"}
FLAG_KEYS = {"verified_98260", "verified_99491"}
REQUIRED_KEYS = IDENTITY_KEYS | C98260_REQUIRED | C99491_ALL_KEYS | RUN_SH_KEYS
REQUIRED_NONZERO = (
    (C98260_OFFSET_KEYS | C99491_OFFSET_KEYS) - C99491_OPTIONAL_KEYS
)


def read_text(path):
    return path.read_text(encoding="utf-8")


def parse_profile(text):
    data = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        data[key.strip()] = value.strip()
    return data


@functools.lru_cache(maxsize=None)
def extract_java_parser():
    src = read_text(MAIN_ACTIVITY)
    start = src.index("private Profile parseProfile(")
    end = src.index("private Profile selectProfile(", start)
    body = src[start:end]
    keys = set(re.findall(r'case\s+"([^"]+)"\s*:', body))
    return keys, body


@functools.lru_cache(maxsize=None)
def extract_c98260_parser():
    src = read_text(KERNEL_PROFILE_H)
    start = src.index("static int cve98260_profile_load_file(")
    end = src.index("static const struct cve98260_profile *cve98260_profile_select(")
    body = src[start:end]
    keys = set(re.findall(r'strcmp\(k,\s*"([^"]+)"\)', body))
    check = re.search(r"if \(!p->timer_site.*?return -1;", body, re.S)
    assert check, "98260 required-key check block not found"
    fields = set(re.findall(r"!p->(\w+)", check.group(0)))
    required = fields | ({"release"} if re.search(r"if \(!have_release\)", body) else set())
    return keys, required


@functools.lru_cache(maxsize=None)
def extract_c99491_parser():
    src = read_text(LENOVO_PROFILE_H)
    start = src.index("static inline int lenovo_profile_load(")
    end = src.index("#endif", start)
    body = src[start:end]
    keys = set(re.findall(r'strcmp\(k,\s*"([^"]+)"\)', body))
    start = src.index("static inline int lenovo_profile_complete(")
    end = src.index("static inline int lenovo_profile_load(", start)
    required = set(re.findall(r"g_prof\.(\w+)", src[start:end]))
    return keys, required


@functools.lru_cache(maxsize=None)
def extract_run_sh_block():
    src = read_text(RUN_SH)
    start = src.index("# Load the kernel profile")
    end = src.index("# A module loaded by another path.")
    assert start < end, "run.sh profile block markers not found"
    return src[start:end]


@functools.lru_cache(maxsize=None)
def extract_run_sh_keys():
    block = extract_run_sh_block()
    return set(re.findall(r"sed -n 's/\^([a-z_][a-z0-9_]*)=//p'", block))


def posix_path(path):
    if os.name == "nt" and shutil.which("cygpath"):
        return subprocess.check_output(
            ["cygpath", "-u", str(path)], text=True
        ).strip()
    return str(path)


HARNESS = """\
set -u
uname() { printf '%s\\n' "$FAKE_KREL"; }
D=$1
. "$2"
printf 'OUT_CVE_PROFILE=%s\\n' "${CVE_PROFILE:-}"
printf 'OUT_CVE_EXPLOIT=%s\\n' "${CVE_EXPLOIT:-}"
printf 'OUT_SYMS=%s\\n' "${SYMS:-}"
"""


class ProfileBlockResult:
    def __init__(self, returncode, stdout, stderr, data_dir):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.data_dir = data_dir

    def output(self):
        values = {}
        for line in self.stdout.splitlines():
            if line.startswith("OUT_") and "=" in line:
                key, value = line.split("=", 1)
                values[key[4:]] = value
        return values


class ProfileFormatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile_text = read_text(PROFILE_PATH)
        cls.profile = parse_profile(cls.profile_text)
        cls.release = cls.profile.get("release", "")
        cls.syms = cls.profile.get("syms", "")

    def test_tb375fc_profile_required_keys(self):
        missing = REQUIRED_KEYS - set(self.profile)
        self.assertFalse(missing, "missing required profile keys: %s" % sorted(missing))
        extra = set(self.profile) - REQUIRED_KEYS
        self.assertFalse(extra, "unknown profile keys: %s" % sorted(extra))

    def test_tb375fc_profile_values(self):
        self.assertEqual(
            self.profile.get("id"), PROFILE_PATH.name[:-len(".profile")],
            "profile id must match the file name",
        )
        for key in sorted(TEXT_KEYS):
            self.assertTrue(self.profile.get(key), "%s must not be empty" % key)
        modes = [m.strip() for m in self.profile["exploits"].split(",") if m.strip()]
        self.assertTrue(modes, "exploits must list at least one mode")
        self.assertTrue(set(modes) <= {"98260", "99491"},
                        "unexpected exploit in exploits=%s" % self.profile["exploits"])
        for key in sorted(FLAG_KEYS):
            self.assertIn(self.profile[key], ("0", "1"), "%s must be 0 or 1" % key)
        for key in sorted(set(self.profile) - TEXT_KEYS - FLAG_KEYS):
            value = int(self.profile[key], 0)
            if key in REQUIRED_NONZERO:
                self.assertNotEqual(value, 0, "%s must be non-zero" % key)
        self.assertTrue((ASSETS / self.syms).is_file(),
                        "symbol table %s is missing from app/assets" % self.syms)

    def test_java_parser_keys(self):
        keys, body = extract_java_parser()
        self.assertEqual(keys, JAVA_KEYS, "App parser key set changed")
        self.assertRegex(
            body, r"p\.release\s*==\s*null[\s\S]*?return null;",
            "App parser must reject a profile without release",
        )

    def test_c98260_parser_keys_and_required(self):
        keys, required = extract_c98260_parser()
        self.assertEqual(keys, C98260_KEYS, "98260 parser key set changed")
        self.assertEqual(required, C98260_REQUIRED,
                         "98260 required key set changed")

    def test_c99491_parser_keys_and_required(self):
        keys, required = extract_c99491_parser()
        self.assertEqual(keys, C99491_ALL_KEYS, "99491 parser key set changed")
        self.assertEqual(required, C99491_REQUIRED,
                         "99491 required key set changed")

    def test_run_sh_parser_keys(self):
        self.assertEqual(extract_run_sh_keys(), RUN_SH_KEYS,
                         "run.sh profile key set changed")

    def test_profile_templates_keys(self):
        for path in PROFILE_TEMPLATES:
            keys = []
            for line in read_text(path).splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                keys.append(line.split("=", 1)[0].strip())
            self.assertEqual(len(keys), len(set(keys)),
                             "%s has duplicate keys" % path.name)
            self.assertEqual(set(keys), REQUIRED_KEYS,
                             "%s keys differ from parser keys" % path.name)

    def test_parsers_agree_with_profile_format(self):
        java_keys, _ = extract_java_parser()
        c98260_keys, c98260_required = extract_c98260_parser()
        c99491_keys, c99491_required = extract_c99491_parser()
        run_keys = extract_run_sh_keys()

        supported = (
            java_keys
            | (c98260_keys - C98260_ALIASES)
            | c99491_keys
            | run_keys
        )
        self.assertEqual(supported, set(self.profile),
                         "parser fields and tb375fc profile keys differ")

        required_by_parser = {
            "App (Java)": {"release"},
            "98260 (C)": c98260_required,
            "99491 (C)": c99491_required,
            "run.sh": run_keys,
        }
        for name, required in required_by_parser.items():
            missing = required - set(self.profile)
            self.assertFalse(missing, "%s requires missing keys: %s"
                             % (name, sorted(missing)))

        self.assertIn("release",
                      java_keys & c98260_keys & c99491_keys & run_keys)
        self.assertEqual(java_keys & c98260_keys,
                         {"display_name", "release", "verified_98260"})
        self.assertEqual(java_keys & run_keys,
                         {"exploits", "release", "syms"})
        self.assertEqual(
            (c98260_keys - C98260_ALIASES) & c99491_keys,
            {"cred_alloc", "cred_cap_eff", "cred_req", "release"},
        )


class RunShProfileBlockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sh = shutil.which("sh") or shutil.which("bash")
        if not cls.sh:
            raise unittest.SkipTest("sh or bash is required for run.sh tests")
        cls.profile_text = read_text(PROFILE_PATH)
        cls.profile = parse_profile(cls.profile_text)
        cls.release = cls.profile["release"]
        cls.syms = cls.profile["syms"]
        cls.block = extract_run_sh_block()
        cls.profile_rel = "profiles/" + PROFILE_PATH.name

    def run_block(self, files=None, env=None):
        with tempfile.TemporaryDirectory(prefix="root-profile-test-") as td:
            root = Path(td)
            (root / "profiles").mkdir()
            for rel, content in (files or {}).items():
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8", newline="\n")
            block_path = root / "block.sh"
            block_path.write_text(self.block, encoding="utf-8", newline="\n")
            harness_path = root / "harness.sh"
            harness_path.write_text(HARNESS, encoding="utf-8", newline="\n")

            data_dir = posix_path(str(root))
            proc_env = os.environ.copy()
            for key in ("CVE_PROFILE", "CVE_EXPLOIT"):
                proc_env.pop(key, None)
            proc_env["FAKE_KREL"] = self.release
            for key, value in (env or {}).items():
                if value is None:
                    proc_env.pop(key, None)
                else:
                    proc_env[key] = value.replace("{D}", data_dir)

            proc = subprocess.run(
                [self.sh, posix_path(str(harness_path)), data_dir,
                 posix_path(str(block_path))],
                cwd=str(root),
                env=proc_env,
                text=True,
                capture_output=True,
                timeout=30,
            )
            return ProfileBlockResult(
                proc.returncode, proc.stdout, proc.stderr, data_dir
            )

    def base_files(self, syms=True):
        files = {self.profile_rel: self.profile_text}
        if syms:
            files[self.syms] = "sym\n"
        return files

    def assert_fail(self, result, code):
        self.assertNotEqual(result.returncode, 0,
                            result.stdout + result.stderr)
        self.assertIn("FAIL=" + code, result.stdout)
        self.assertEqual(result.output(), {})

    def test_explicit_profile_default_exploit(self):
        result = self.run_block(
            self.base_files(),
            {"CVE_PROFILE": "{D}/" + self.profile_rel},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        out = result.output()
        self.assertEqual(out["CVE_PROFILE"],
                         result.data_dir + "/" + self.profile_rel)
        self.assertEqual(out["CVE_EXPLOIT"], "98260")
        self.assertEqual(out["SYMS"], self.syms)

    def test_explicit_profile_exploit_99491(self):
        result = self.run_block(
            self.base_files(),
            {"CVE_PROFILE": "{D}/" + self.profile_rel, "CVE_EXPLOIT": "99491"},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        out = result.output()
        self.assertEqual(out["CVE_EXPLOIT"], "99491")
        self.assertEqual(out["SYMS"], self.syms)

    def test_auto_select_profile_by_uname(self):
        result = self.run_block(self.base_files())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        out = result.output()
        self.assertEqual(out["CVE_PROFILE"],
                         result.data_dir + "/" + self.profile_rel)
        self.assertEqual(out["CVE_EXPLOIT"], "98260")
        self.assertEqual(out["SYMS"], self.syms)

    def test_auto_select_skips_other_kernel_profile(self):
        other = self.profile_text.replace(self.release, "6.1.999-other-kernel")
        self.assertNotEqual(other, self.profile_text)
        files = {
            "profiles/a-other.profile": other,
            "profiles/b-match.profile": self.profile_text,
            self.syms: "sym\n",
        }
        result = self.run_block(files)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        out = result.output()
        self.assertEqual(out["CVE_PROFILE"],
                         result.data_dir + "/profiles/b-match.profile")

    def test_missing_profile(self):
        other = self.profile_text.replace(self.release, "6.1.999-other-kernel")
        result = self.run_block({"profiles/a-other.profile": other})
        self.assert_fail(result, "missing_profile")

    def test_missing_explicit_profile_file(self):
        result = self.run_block(
            {},
            {"CVE_PROFILE": "{D}/profiles/no-such.profile"},
        )
        self.assert_fail(result, "missing_profile")

    def test_profile_release_mismatch(self):
        result = self.run_block(
            self.base_files(),
            {"CVE_PROFILE": "{D}/" + self.profile_rel,
             "FAKE_KREL": "6.1.999-other-kernel"},
        )
        self.assert_fail(result, "profile_mismatch")

    def test_exploit_not_in_profile(self):
        profile = self.profile_text.replace(
            "exploits=98260,99491", "exploits=98260"
        )
        self.assertNotEqual(profile, self.profile_text)
        result = self.run_block(
            {self.profile_rel: profile, self.syms: "sym\n"},
            {"CVE_PROFILE": "{D}/" + self.profile_rel, "CVE_EXPLOIT": "99491"},
        )
        self.assert_fail(result, "exploit_not_in_profile")

    def test_missing_ko_syms(self):
        result = self.run_block(
            self.base_files(syms=False),
            {"CVE_PROFILE": "{D}/" + self.profile_rel},
        )
        self.assert_fail(result, "missing_ko_syms")

    def test_syms_default_name(self):
        profile = "\n".join(
            line for line in self.profile_text.splitlines()
            if not line.startswith("syms=")
        ) + "\n"
        default_syms = "ko-syms-%s.txt" % self.release
        result = self.run_block(
            {self.profile_rel: profile, default_syms: "sym\n"},
            {"CVE_PROFILE": "{D}/" + self.profile_rel},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.output()["SYMS"], default_syms)


if __name__ == "__main__":
    unittest.main(verbosity=2)
