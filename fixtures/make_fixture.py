#!/usr/bin/env python3
"""Build a small synthetic APK for testing Reweave end to end.

This is not a real game. It contains Unity-shaped markers and real small ELF
libraries so Rizin has something to analyze. It exists only for tests/demos.
"""

from __future__ import annotations

import argparse
import shutil
import zipfile
from pathlib import Path


def find_small_elf() -> Path:
    candidates = [
        Path("/system/bin/cmd"),
        Path("/system/bin/sh"),
        Path("/system/bin/toybox"),
    ]
    for c in candidates:
        if c.is_file() and c.stat().st_size < 1024 * 1024:
            return c
    # Fallback: the bundled rizin binary is large but real.
    fallback = Path(__file__).resolve().parents[1] / "tools/data/data/org.rizinorg.rizininstaller/bin/rizin"
    if fallback.is_file():
        return fallback
    raise SystemExit("no small ELF found for fixture")


def find_dex() -> Path | None:
    roots = [Path("/system/framework"), Path("/apex/com.android.art/jars")]
    for root in roots:
        if not root.exists():
            continue
        for p in root.rglob("*.dex"):
            try:
                if p.is_file() and 64 * 1024 < p.stat().st_size < 4 * 1024 * 1024:
                    return p
            except OSError:
                continue
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("build/fixture.apk"))
    args = ap.parse_args()

    elf = find_small_elf()
    dex = find_dex()
    out: Path = args.out
    out.parent.mkdir(parents=True, exist_ok=True)

    manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.reweavefixture">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
    <application android:label="Reweave Fixture" android:theme="@style/Theme.App">
        <activity android:name=".MainActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"""

    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", manifest)
        z.writestr("lib/arm64-v8a/libunity.so", elf.read_bytes())
        z.writestr("lib/arm64-v8a/libil2cpp.so", elf.read_bytes())
        z.writestr("assets/bin/Data/global-metadata.dat", b"Unity Global Metadata (fixture)\n")
        z.writestr(
            "assets/bin/Data/Managed/Metadata/global-metadata.dat",
            b"Unity Global Metadata (fixture, managed metadata path)\n",
        )
        z.writestr("assets/bin/Data/level0", b"fixture level zero\n")
        z.writestr("assets/bin/Data/level1", b"fixture level one\n")
        z.writestr("assets/unity assets/resources.assets", b"fixture asset bundle\n")
        if dex is not None:
            z.writestr("classes.dex", dex.read_bytes())

    print(f"fixture: {out} ({out.stat().st_size} bytes)")
    print(f"elf: {elf}")
    print(f"dex: {dex if dex else 'none'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
