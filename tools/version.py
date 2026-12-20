#!/usr/bin/env python3
"""Check or bump the Root My Lenovo version.

The version lives in app/AndroidManifest.xml (versionName + versionCode) and
is repeated in MainActivity.java, build_apk.sh, README.md and README.zh-TW.md.
CHANGELOG.md must contain a section for the current version.

Usage (from the repository root):
    python tools/version.py check
    python tools/version.py bump <x.y.z>
"""

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "app" / "AndroidManifest.xml"
MAIN_ACTIVITY = (
    ROOT / "app" / "src" / "com" / "shunyung" / "rootmylenovo" / "MainActivity.java"
)
BUILD_APK = ROOT / "build_apk.sh"
README_EN = ROOT / "README.md"
README_ZH = ROOT / "README.zh-TW.md"
CHANGELOG = ROOT / "CHANGELOG.md"

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
APK_NAME_RE = re.compile(r"RootMyLenovo-TB375FC-v(\d+\.\d+\.\d+)\.apk")
JAVA_VERSION_RE = re.compile(
    r'private static final String VERSION = "([^"]+)";'
)
README_EN_VERSION_RE = re.compile(r"\(version (\d+\.\d+\.\d+)\)")
README_ZH_VERSION_RE = re.compile(r"（版本 (\d+\.\d+\.\d+)）")
CHANGELOG_HEADING_RE = re.compile(r"^## v(\d+\.\d+\.\d+)\s*$", re.MULTILINE)
CODE_RE = re.compile(r'android:versionCode="(\d+)"')
NAME_RE = re.compile(r'android:versionName="([^"]+)"')


def read(path):
    return path.read_bytes().decode("utf-8")


def write(path, text):
    path.write_bytes(text.encode("utf-8"))


def read_manifest():
    try:
        root = ET.parse(MANIFEST).getroot()
    except ET.ParseError as exc:
        raise ValueError("cannot parse %s: %s" % (MANIFEST, exc))
    name = root.get(ANDROID_NS + "versionName")
    code = root.get(ANDROID_NS + "versionCode")
    if not name or not VERSION_RE.match(name):
        raise ValueError("%s: missing or invalid android:versionName" % MANIFEST.name)
    if not code or not code.isdigit() or int(code) <= 0:
        raise ValueError("%s: missing or invalid android:versionCode" % MANIFEST.name)
    return name, int(code)


def check_readme(path, version_pattern):
    errors = []
    text = read(path)
    apk_versions = APK_NAME_RE.findall(text)
    if not apk_versions:
        errors.append("%s: no RootMyLenovo-TB375FC-v<version>.apk reference" % path.name)
    for found in sorted(set(apk_versions)):
        if found != CURRENT[0]:
            errors.append(
                "%s: APK name uses v%s, expected v%s" % (path.name, found, CURRENT[0])
            )
    named = version_pattern.findall(text)
    if not named:
        errors.append("%s: no version label found" % path.name)
    for found in sorted(set(named)):
        if found != CURRENT[0]:
            errors.append(
                "%s: version label is %s, expected %s" % (path.name, found, CURRENT[0])
            )
    return errors


CURRENT = (None, None)


def check_all():
    global CURRENT
    errors = []
    try:
        CURRENT = read_manifest()
    except ValueError as exc:
        return [str(exc)]
    version, code = CURRENT

    try:
        java = read(MAIN_ACTIVITY)
        matches = JAVA_VERSION_RE.findall(java)
        if len(matches) != 1:
            errors.append(
                "MainActivity.java: expected one VERSION constant, found %d"
                % len(matches)
            )
        elif matches[0] != version:
            errors.append(
                "MainActivity.java: VERSION is %s, expected %s"
                % (matches[0], version)
            )
    except OSError as exc:
        errors.append("MainActivity.java: %s" % exc)

    try:
        build = read(BUILD_APK)
        found = sorted(set(APK_NAME_RE.findall(build)))
        if not found:
            errors.append("build_apk.sh: no APK output filename found")
        for item in found:
            if item != version:
                errors.append(
                    "build_apk.sh: APK name uses v%s, expected v%s" % (item, version)
                )
    except OSError as exc:
        errors.append("build_apk.sh: %s" % exc)

    for path, pattern in (
        (README_EN, README_EN_VERSION_RE),
        (README_ZH, README_ZH_VERSION_RE),
    ):
        try:
            errors.extend(check_readme(path, pattern))
        except OSError as exc:
            errors.append("%s: %s" % (path.name, exc))

    try:
        changelog = read(CHANGELOG)
        headings = CHANGELOG_HEADING_RE.findall(changelog)
        if version not in headings:
            errors.append("CHANGELOG.md: missing section '## v%s'" % version)
        elif headings[0] != version:
            errors.append(
                "CHANGELOG.md: first section is v%s, expected latest v%s"
                % (headings[0], version)
            )
    except OSError as exc:
        errors.append("CHANGELOG.md: %s" % exc)

    return errors


def bump_version(new_version):
    if not VERSION_RE.match(new_version):
        raise ValueError("version must be X.Y.Z (got %s)" % new_version)
    old_version, old_code = read_manifest()
    if tuple(map(int, new_version.split("."))) <= tuple(map(int, old_version.split("."))):
        raise ValueError(
            "new version %s must be greater than current %s"
            % (new_version, old_version)
        )
    new_code = old_code + 1
    new_apk = "RootMyLenovo-TB375FC-v%s.apk" % new_version

    manifest = read(MANIFEST)
    manifest, n1 = CODE_RE.subn('android:versionCode="%d"' % new_code, manifest)
    manifest, n2 = NAME_RE.subn('android:versionName="%s"' % new_version, manifest)
    if n1 != 1 or n2 != 1:
        raise ValueError("AndroidManifest.xml: version fields not found once")

    java = read(MAIN_ACTIVITY)
    java, n = JAVA_VERSION_RE.subn(
        'private static final String VERSION = "%s";' % new_version, java
    )
    if n != 1:
        raise ValueError("MainActivity.java: VERSION constant not found once")

    build = read(BUILD_APK)
    build, n = APK_NAME_RE.subn(new_apk, build)
    if n < 1:
        raise ValueError("build_apk.sh: APK output filename not found")

    updates = {MANIFEST: manifest, MAIN_ACTIVITY: java, BUILD_APK: build}

    for path, label_pattern in (
        (README_EN, r"(\(version )\d+\.\d+\.\d+(\))"),
        (README_ZH, r"(（版本 )\d+\.\d+\.\d+(）)"),
    ):
        text = read(path)
        text, n_apk = APK_NAME_RE.subn(new_apk, text)
        text, n_label = re.subn(
            label_pattern, r"\g<1>%s\g<2>" % new_version, text
        )
        if n_apk < 1 or n_label < 1:
            raise ValueError("%s: version references not found" % path.name)
        updates[path] = text

    changelog = read(CHANGELOG) if CHANGELOG.exists() else "# Changelog\n\n"
    heading = "## v%s" % new_version
    if not re.search(r"^%s\s*$" % re.escape(heading), changelog, re.MULTILINE):
        first = CHANGELOG_HEADING_RE.search(changelog)
        section = "%s\n\n### Changes\n- TODO\n\n" % heading
        if first:
            changelog = changelog[:first.start()] + section + changelog[first.start():]
        else:
            changelog = changelog.rstrip() + "\n\n" + section
        updates[CHANGELOG] = changelog

    for path, text in updates.items():
        write(path, text)
    return old_version, old_code, new_version, new_code, sorted(updates)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("check", "bump"))
    parser.add_argument("version", nargs="?")
    args = parser.parse_args(argv)

    if args.command == "check":
        if args.version:
            parser.error("check takes no version argument")
        errors = check_all()
        if errors:
            for error in errors:
                print("ERROR: " + error, file=sys.stderr)
            return 1
        version, code = CURRENT
        print(
            "OK: version %s (versionCode %d) matches AndroidManifest.xml, "
            "MainActivity.java, build_apk.sh, README.md, README.zh-TW.md and "
            "CHANGELOG.md" % (version, code)
        )
        return 0

    if not args.version:
        parser.error("bump requires a version (X.Y.Z)")
    try:
        old_version, old_code, new_version, new_code, paths = bump_version(args.version)
    except (OSError, ValueError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    print(
        "Bumped %s (versionCode %d) -> %s (versionCode %d)"
        % (old_version, old_code, new_version, new_code)
    )
    for path in paths:
        print("  updated " + path.relative_to(ROOT).as_posix())
    print("Fill in the CHANGELOG.md section, then run: python tools/version.py check")
    return 0


if __name__ == "__main__":
    sys.exit(main())
