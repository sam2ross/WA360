#!/usr/bin/env python3
"""Build WA360.dylib, WA360Prefs.bundle, and a rootless iphoneos-arm64 .deb without Theos."""

import hashlib
import io
import lzma
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "build"
STAGE = BUILD / "stage"

PACKAGE_ID = "dev.sam2ross.wa360"
VERSION = "1.0.0"
ARCH = "iphoneos-arm64"
MIN_IOS = "15.0"

TWEAK_SRCS = [
    ROOT / "src" / "WA360Config.m",
    ROOT / "src" / "WA360Rebind.c",
    ROOT / "src" / "WA360Text.m",
    ROOT / "src" / "WA360Hooks.m",
]
PREFS_SRCS = [
    ROOT / "prefs" / "WA360Prefs.m",
]


def run(cmd, **kwargs):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    return subprocess.run(cmd, check=True, **kwargs)


def compile_universal_tweak(out_path: Path):
    slices = []
    for target_arch in ("arm64", "arm64e"):
        slice_path = BUILD / f"WA360.{target_arch}.dylib"
        cmd = [
            "xcrun", "-sdk", "iphoneos", "clang",
            "-target", f"{target_arch}-apple-ios{MIN_IOS}",
            "-dynamiclib",
            "-O2",
            "-fobjc-arc",
            "-fvisibility=hidden",
            "-Wall", "-Werror", "-Wno-unused-parameter",
            "-install_name", "/var/jb/Library/MobileSubstrate/DynamicLibraries/WA360.dylib",
            "-framework", "Foundation",
            "-framework", "UIKit",
            "-framework", "CoreFoundation",
            "-o", str(slice_path),
            *(str(s) for s in TWEAK_SRCS),
        ]
        run(cmd)
        slices.append(slice_path)

    run(["lipo", "-create", *(str(s) for s in slices), "-output", str(out_path)])
    run(["ldid", "-Cadhoc", "-S", str(out_path)])


def compile_universal_prefs(out_path: Path):
    slices = []
    for target_arch in ("arm64", "arm64e"):
        slice_path = BUILD / f"WA360Prefs.{target_arch}"
        cmd = [
            "xcrun", "-sdk", "iphoneos", "clang",
            "-target", f"{target_arch}-apple-ios{MIN_IOS}",
            "-bundle",
            "-O2",
            "-fobjc-arc",
            "-Wall", "-Werror", "-Wno-unused-parameter",
            "-Wl,-undefined,dynamic_lookup",
            "-framework", "Foundation",
            "-framework", "UIKit",
            "-framework", "CoreFoundation",
            "-o", str(slice_path),
            *(str(s) for s in PREFS_SRCS),
        ]
        run(cmd)
        slices.append(slice_path)

    run(["lipo", "-create", *(str(s) for s in slices), "-output", str(out_path)])
    run(["ldid", "-Cadhoc", "-S", str(out_path)])


def verify_binary(bin_path: Path, forbid_ivar_imports: bool = False):
    lipo_out = run(["lipo", "-info", str(bin_path)], capture_output=True, text=True).stdout.strip()
    print(f"  lipo: {lipo_out}")
    if "arm64" not in lipo_out or "arm64e" not in lipo_out:
        raise RuntimeError(f"{bin_path.name} missing arm64 or arm64e slice: {lipo_out}")

    ldid_out = run(["ldid", "-h", str(bin_path)], capture_output=True, text=True).stdout
    print(f"  ldid -h:\n{ldid_out.strip()}")

    cs_proc = subprocess.run(["codesign", "-dvvv", str(bin_path)], capture_output=True, text=True, check=True)
    cs_out = cs_proc.stdout + cs_proc.stderr
    if "flags=0x2(adhoc)" not in cs_out or "sha256" not in cs_out.lower():
        raise RuntimeError(f"{bin_path.name} missing adhoc/sha256 signature:\n{cs_out}")
    if "TeamIdentifier=not set" not in cs_out:
        raise RuntimeError(f"{bin_path.name} expected TeamIdentifier=not set:\n{cs_out}")
    print(f"  codesign -dvvv OK ({bin_path.name}: adhoc, sha256, TeamIdentifier=not set)")

    if forbid_ivar_imports:
        nm_out = run(["nm", "-u", "-arch", "arm64e", str(bin_path)], capture_output=True, text=True).stdout
        for line in nm_out.splitlines():
            if "OBJC_IVAR_$_PS" in line:
                raise RuntimeError(f"Forbidden private ivar import in {bin_path.name}: {line}")
        print(f"  nm -u OK (no private PS* ivar imports in {bin_path.name})")


def make_tar_xz(entries: list[tuple[str, bytes, int]]) -> bytes:
    """Create a deterministic tar.xz archive from (arcname, data_or_None_for_dir, mode)."""
    buf = io.BytesIO()
    now = int(time.time())
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for arcname, payload, mode in entries:
            ti = tarfile.TarInfo(name=arcname)
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "wheel"
            ti.mtime = now
            ti.mode = mode
            if payload is None:
                ti.type = tarfile.DIRTYPE
                ti.size = 0
                tf.addfile(ti)
            else:
                ti.type = tarfile.REGTYPE
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
    return lzma.compress(buf.getvalue(), format=lzma.FORMAT_XZ, preset=6)


def ar_member(name: str, data: bytes, mtime: int) -> bytes:
    header = (
        f"{name:<16}"
        f"{mtime:<12d}"
        f"{0:<6d}"
        f"{0:<6d}"
        f"{0o100644:<8o}"
        f"{len(data):<10d}"
        "`\n"
    ).encode("ascii")
    assert len(header) == 60
    pad = b"\n" if (len(data) % 2 == 1) else b""
    return header + data + pad


def build_deb(dylib_path: Path, prefs_bin_path: Path, deb_path: Path):
    control_bytes = (ROOT / "package" / "control").read_bytes()
    if not control_bytes.endswith(b"\n"):
        control_bytes += b"\n"

    dylib_bytes = dylib_path.read_bytes()
    filter_plist = (ROOT / "layout" / "WA360.plist").read_bytes()
    prefs_bytes = prefs_bin_path.read_bytes()
    prefs_info = (ROOT / "prefs" / "Info.plist").read_bytes()
    prefs_root = (ROOT / "prefs" / "Root.plist").read_bytes()
    prefs_entry = (ROOT / "prefs" / "Entry.plist").read_bytes()

    installed_kb = max(1, (len(dylib_bytes) + len(filter_plist) + len(prefs_bytes) +
                           len(prefs_info) + len(prefs_root) + len(prefs_entry) + 1023) // 1024)
    control_bytes += f"Installed-Size: {installed_kb}\n".encode("utf-8")

    control_tar_xz = make_tar_xz([
        ("./", None, 0o755),
        ("./control", control_bytes, 0o644),
    ])

    data_entries = [
        ("./", None, 0o755),
        ("./var/", None, 0o755),
        ("./var/jb/", None, 0o755),
        ("./var/jb/Library/", None, 0o755),
        ("./var/jb/Library/MobileSubstrate/", None, 0o755),
        ("./var/jb/Library/MobileSubstrate/DynamicLibraries/", None, 0o755),
        ("./var/jb/Library/MobileSubstrate/DynamicLibraries/WA360.dylib", dylib_bytes, 0o755),
        ("./var/jb/Library/MobileSubstrate/DynamicLibraries/WA360.plist", filter_plist, 0o644),
        ("./var/jb/Library/PreferenceBundles/", None, 0o755),
        ("./var/jb/Library/PreferenceBundles/WA360Prefs.bundle/", None, 0o755),
        ("./var/jb/Library/PreferenceBundles/WA360Prefs.bundle/WA360Prefs", prefs_bytes, 0o755),
        ("./var/jb/Library/PreferenceBundles/WA360Prefs.bundle/Info.plist", prefs_info, 0o644),
        ("./var/jb/Library/PreferenceBundles/WA360Prefs.bundle/Root.plist", prefs_root, 0o644),
        ("./var/jb/Library/PreferenceLoader/", None, 0o755),
        ("./var/jb/Library/PreferenceLoader/Preferences/", None, 0o755),
        ("./var/jb/Library/PreferenceLoader/Preferences/WA360.plist", prefs_entry, 0o644),
    ]
    data_tar_xz = make_tar_xz(data_entries)

    now = int(time.time())
    deb_bytes = (
        b"!<arch>\n"
        + ar_member("debian-binary", b"2.0\n", now)
        + ar_member("control.tar.xz", control_tar_xz, now)
        + ar_member("data.tar.xz", data_tar_xz, now)
    )
    deb_path.write_bytes(deb_bytes)
    sha256 = hashlib.sha256(deb_bytes).hexdigest()
    print(f"Built {deb_path} ({len(deb_bytes)} bytes, sha256={sha256})")


def main():
    if BUILD.exists():
        shutil.rmtree(BUILD)
    BUILD.mkdir(parents=True)

    dylib_path = BUILD / "WA360.dylib"
    prefs_path = BUILD / "WA360Prefs"
    deb_path = BUILD / f"{PACKAGE_ID}_{VERSION}_{ARCH}.deb"

    compile_universal_tweak(dylib_path)
    verify_binary(dylib_path)

    compile_universal_prefs(prefs_path)
    verify_binary(prefs_path, forbid_ivar_imports=True)

    build_deb(dylib_path, prefs_path, deb_path)


if __name__ == "__main__":
    sys.exit(main())
