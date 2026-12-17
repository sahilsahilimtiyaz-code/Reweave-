#!/usr/bin/env python3
"""Tests for reweave. Run with: python3 -m unittest discover -s tests -v"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REWEAVE = ROOT / "reweave.py"
FIXTURE = ROOT / "fixtures" / "make_fixture.py"
PY = sys.executable


def run(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run([PY, *map(str, args)], capture_output=True, text=True, **kwargs)


class ReweaveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory(prefix="reweave-tests-")
        root = Path(cls.tmp.name)
        cls.fixture = root / "fixture.apk"
        cls.out = root / "out"
        made = run([FIXTURE, "--out", cls.fixture])
        assert made.returncode == 0, made.stderr
        scanned = run([REWEAVE, "scan", cls.fixture, "-o", cls.out])
        assert scanned.returncode == 0, scanned.stderr
        cls.report = json.loads((cls.out / "report.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_fixture_engine_and_counts(self) -> None:
        self.assertEqual(self.report["engine"]["primary"], "Unity")
        self.assertEqual(self.report["engine"]["confidence"], "high")
        self.assertGreaterEqual(self.report["counts"]["native_libs"], 2)
        self.assertEqual(self.report["manifest"]["package"], "com.example.reweavefixture")
        self.assertEqual(self.report["manifest"]["min_sdk"], 24)

    def test_report_and_scaffold_exist(self) -> None:
        for rel in ("report.md", "report.json", "RECOVERY.md", "architecture.mmd", "rebuild/README.md", "rebuild/CMakeLists.txt", "rebuild/UNVERIFIED.md"):
            self.assertTrue((self.out / rel).is_file(), rel)
            self.assertGreater((self.out / rel).stat().st_size, 0, rel)
        md = (self.out / "report.md").read_text(encoding="utf-8")
        self.assertIn("Unity", md)
        self.assertIn("What this is and is not", md)
        mmd = (self.out / "architecture.mmd").read_text(encoding="utf-8")
        self.assertIn("graph TB", mmd)
        cmake = (self.out / "rebuild" / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertIn("add_library", cmake)
        smoke = (self.out / "rebuild" / "src" / "smoke.cpp").read_text(encoding="utf-8")
        self.assertIn("reweave::modules::", smoke)

    def test_verify_ok(self) -> None:
        r = run([REWEAVE, "verify", self.out, "--deep"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK", r.stdout)

    def test_verify_detects_tamper(self) -> None:
        tamper = Path(self.tmp.name) / "tamper"
        shutil.copytree(self.out, tamper)
        report_path = tamper / "report.json"
        data = json.loads(report_path.read_text(encoding="utf-8"))
        data["counts"]["native_libs"] += 1
        report_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        r = run([REWEAVE, "verify", tamper])
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAILED", r.stdout)

    def test_verify_missing_file(self) -> None:
        broken = Path(self.tmp.name) / "broken"
        shutil.copytree(self.out, broken)
        (broken / "report.md").unlink()
        r = run([REWEAVE, "verify", broken])
        self.assertEqual(r.returncode, 1)
        self.assertIn("missing", r.stdout)

    def test_json_prefix_array_regression(self) -> None:
        sys.path.insert(0, str(ROOT))
        import reweave

        self.assertEqual(reweave.json_prefix("[1, 2, 3]"), [1, 2, 3])
        self.assertEqual(reweave.json_prefix('{"a": 1}'), {"a": 1})
        # A leading array whose elements are objects must not be parsed as an object.
        self.assertEqual(reweave.json_prefix('[{"a": 1}, {"b": 2}]'), [{"a": 1}, {"b": 2}])

    def test_application_label(self) -> None:
        sys.path.insert(0, str(ROOT))
        import reweave

        aapt2_text = (
            "E: application (line=10)\n"
            "        A: ...android:label(0x01010001)=@0x7f11004e\n"
            "        A: ...android:allowBackup(0x01010280)=true\n"
        )
        self.assertEqual(reweave.application_label(aapt2_text), "@0x7f11004e")
        xml_text = '<application android:label="My Game" android:icon="@drawable/ic">'
        self.assertEqual(reweave.application_label(xml_text), "My Game")

    def test_scaffold_builds_and_runs(self) -> None:
        cxx = shutil.which("clang++") or shutil.which("g++")
        if not cxx:
            self.skipTest("no C++ compiler")
        rebuild = self.out / "rebuild"
        sources = [rebuild / "src" / "smoke.cpp"]
        sources += sorted((rebuild / "src" / "modules").rglob("*.cpp"))
        exe = Path(self.tmp.name) / "reweave_smoke"
        env = os.environ.copy()
        libdirs = [str(Path.home() / "usr/lib"), "/data/user/0/com.hm.ide/files/usr/lib"]
        env["LD_LIBRARY_PATH"] = ":".join(libdirs + ([env["LD_LIBRARY_PATH"]] if env.get("LD_LIBRARY_PATH") else []))
        r = subprocess.run(
            [cxx, "-std=c++17", *map(str, sources), "-I", str(rebuild / "src"), "-o", str(exe)],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        r2 = subprocess.run([str(exe)], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0, r2.stderr)

    def test_recovery_mode(self) -> None:
        out = Path(self.tmp.name) / "recover-out"
        r = run([REWEAVE, "scan", self.fixture, "-o", out, "--recover", "--max-native-functions", "10"])
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertTrue(data["recovery"]["requested"])
        self.assertTrue(data["reconstruction"]["source_recovery"]["original_source"] is False)
        self.assertEqual(data["recovery"]["dex"]["status"], "not-applicable")
        self.assertGreater(data["recovery"]["native"]["functions_recovered"], 0)
        self.assertEqual(data["recovery"]["native"]["mode"], "rizin-disassembly")
        self.assertFalse(data["recovery"]["native"]["is_source"])
        self.assertTrue((out / "RECOVERY.md").is_file())
        md = (out / "RECOVERY.md").read_text(encoding="utf-8")
        self.assertIn("disassembly", md.lower())
        self.assertIn("not original c++ source", md.lower())
        self.assertEqual(run([REWEAVE, "verify", out, "--deep"]).returncode, 0)

    def test_iw_asset_marker(self) -> None:
        src = Path(self.tmp.name) / "iw-src"
        src.mkdir()
        (src / "iw_00.iwd").write_bytes(b"fixture")
        out = Path(self.tmp.name) / "iw-out"
        r = run([REWEAVE, "scan", src, "-o", out])
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(data["engine"]["primary"], "IW Engine")
        self.assertEqual(data["engine"]["confidence"], "medium")

    def test_source_tree(self) -> None:
        src = Path(self.tmp.name) / "src"
        (src / "src").mkdir(parents=True)
        (src / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.16)\nproject(fixture C)\n", encoding="utf-8")
        (src / "src" / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
        out = Path(self.tmp.name) / "src-out"
        r = run([REWEAVE, "scan", src, "-o", out])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(run([REWEAVE, "verify", out]).returncode, 0)
        data = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(data["counts"]["files"], 2)
        self.assertEqual(data["target"]["kind"], "source")

    @unittest.skipUnless((ROOT / "build/fdroid.apk").is_file(), "real test APK not present")
    def test_real_apk_manifest_and_dex(self) -> None:
        out = Path(self.tmp.name) / "fdroid-out"
        r = run([
            REWEAVE, "scan", ROOT / "build/fdroid.apk", "-o", out,
            "--max-native-libs", "1", "--max-dex-files", "1",
        ])
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(data["manifest"]["package"], "org.fdroid.fdroid")
        self.assertGreater(data["counts"]["classes"], 1000)
        self.assertEqual(run([REWEAVE, "verify", out, "--deep"]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
