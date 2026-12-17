#!/usr/bin/env python3
"""
reweave - engine reconstruction workbench for Android games and source trees.

reweave inspects an APK or source tree, fingerprints the engine/format, inventories
what is recoverable, and writes a reconstruction blueprint plus a clearly labelled
placeholder scaffold. It does not recover original source code and does not claim
to produce a playable clone.

Usage:
    python3 reweave.py scan TARGET -o OUTPUT_DIR
    python3 reweave.py verify OUTPUT_DIR
    python3 reweave.py version
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

VERSION = "0.2.0"
TOOL = "reweave"
DEFAULT_MAX_NATIVE_LIBS = 6
DEFAULT_MAX_DEX_FILES = 5
DEFAULT_MAX_MANAGED = 5
DEFAULT_MAX_NATIVE_FUNCTIONS = 40
DEFAULT_MAX_STRING_KEEP = 4000
DEFAULT_MAX_LIB_BYTES = 400 * 1024 * 1024
DEFAULT_RECOVERY_TIMEOUT = 900

ENGINE_ORDER = ["Unreal", "IW Engine", "Unity", "Cocos", "Godot", "Custom/Unknown"]

THEME_PATTERNS = {
    "audio": r"\b(audio|sound|music|voice|podcast|fmod|midis)\b",
    "physics": r"\b(physics|physx|box2d|bullet|collision|raycast|rigidbody|gravity)\b",
    "networking": r"\b(network|netcode|server|client|websocket|grpc|protobuf|http|socket|lobby|matchmaking)\b",
    "ui/ux": r"\b(ui|ux|screen|menu|hud|widget|layout|gui|animation)\b",
    "analytics/ads": r"\b(analytics|telemetry|crash|ads?|advertisement|monetization|rewarded|interstitial)\b",
    "save/metadata": r"\b(save|serialization|json|xml|prefab|scriptableobject|assetbundle|localization|locale)\b",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def eprint(*args: Any) -> None:
    print(*args, file=sys.stderr)


def human_size(n: int | None) -> str:
    if n is None:
        return "?"
    n = int(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.1f}{unit}" if unit != "B" else f"{n}B"
        n /= 1024
    return f"{n:.1f}TiB"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def size_of(root: Path, name: str, sizes: dict[str, int] | None = None) -> int:
    if sizes and name in sizes:
        return int(sizes[name])
    try:
        return (root / name).stat().st_size
    except OSError:
        return 0


def run_cmd(cmd: list[str], timeout: int = 120, env: dict[str, str] | None = None) -> tuple[int, bytes, bytes]:
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, b"", b"timeout"
    except FileNotFoundError:
        return 127, b"", b"command not found"


def aapt2_env() -> dict[str, str]:
    env = os.environ.copy()
    candidates = [
        str(Path.home() / "usr" / "lib"),
        "/data/user/0/com.hm.ide/files/usr/lib",
    ]
    existing = env.get("LD_LIBRARY_PATH")
    env["LD_LIBRARY_PATH"] = ":".join([c for c in candidates + ([existing] if existing else []) if c])
    return env


def json_prefix(text: str) -> Any | None:
    text = text.strip()
    if not text:
        return None
    dec = json.JSONDecoder()
    order = [("[", "]"), ("{", "}")] if text.startswith("[") else [("{", "}"), ("[", "]")]
    for opener, _closer in order:
        start = text.find(opener)
        if start == -1:
            continue
        try:
            obj, _ = dec.raw_decode(text[start:])
            return obj
        except json.JSONDecodeError:
            continue
    return None


def find_rizin() -> Path | None:
    here = Path(__file__).resolve().parent
    candidates = [
        here / "tools/data/data/org.rizinorg.rizininstaller/bin/rizin",
        Path("/data/user/0/com.hm.ide/files/reweave/tools/data/data/org.rizinorg.rizininstaller/bin/rizin"),
        Path(shutil.which("rizin") or ""),
    ]
    for c in candidates:
        if c and c.is_file() and os.access(c, os.X_OK):
            return c
    return None


def rizin_json(rizin: Path | None, path: Path, cmd: str, timeout: int = 90) -> Any | None:
    if rizin is None:
        return None
    rc, out, _err = run_cmd(
        [str(rizin), "-2", "-q", "-e", "scr.color=false", "-c", cmd, str(path)],
        timeout=timeout,
    )
    if rc != 0:
        return None
    return json_prefix(out.decode("utf-8", "replace"))


def u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def i32(data: bytes, off: int) -> int:
    return struct.unpack_from("<i", data, off)[0]


def elf_basic(head: bytes) -> dict[str, Any]:
    if len(head) < 52 or head[:4] != b"\x7fELF":
        return {}
    cls = head[4]
    endian = "<" if head[5] == 1 else ">"
    if cls == 2:
        bits = 64
        etype = struct.unpack_from(endian + "H", head, 16)[0]
        machine = struct.unpack_from(endian + "H", head, 18)[0]
        entry = struct.unpack_from(endian + "Q", head, 24)[0]
        phoff = struct.unpack_from(endian + "Q", head, 32)[0]
        shoff = struct.unpack_from(endian + "Q", head, 40)[0]
    elif cls == 1:
        bits = 32
        etype = struct.unpack_from(endian + "H", head, 16)[0]
        machine = struct.unpack_from(endian + "H", head, 18)[0]
        entry = struct.unpack_from(endian + "I", head, 24)[0]
        phoff = struct.unpack_from(endian + "I", head, 28)[0]
        shoff = struct.unpack_from(endian + "I", head, 32)[0]
    else:
        return {"elf_class": cls}
    machines = {3: "x86", 62: "x86-64", 83: "ARM", 183: "AArch64", 243: "RISC-V"}
    types = {1: "REL (relocatable)", 2: "EXEC (executable)", 3: "DYN (shared/PIE)", 4: "CORE"}
    return {
        "format": "ELF",
        "elf_class": f"ELF{cls}",
        "bits": bits,
        "endian": "LE" if endian == "<" else "BE",
        "type": types.get(etype, str(etype)),
        "machine": machines.get(machine, str(machine)),
        "machine_id": machine,
        "entry": hex(entry),
        "phoff": phoff,
        "shoff": shoff,
        "stripped_unknown": True,
    }


def clean_string(value: Any, min_len: int = 4, max_len: int = 300) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip()
    if len(s) < min_len or len(s) > max_len:
        return None
    if any((ord(c) < 32 and c not in "\t\n\r") for c in s):
        return None
    return s


def analyze_native(path: Path, rizin: Path | None, max_strings: int = DEFAULT_MAX_STRING_KEEP) -> dict[str, Any]:
    result: dict[str, Any] = {
        "path": None,
        "size": path.stat().st_size if path.exists() else 0,
        "sha256": None,
        "format": None,
        "analysis_tool": "none",
        "limitations": [],
    }
    try:
        result["sha256"] = sha256_file(path)
    except OSError:
        pass
    with path.open("rb") as f:
        head = f.read(4096)
    basic = elf_basic(head)
    result.update({k: v for k, v in basic.items() if k not in ("stripped_unknown",)})
    if basic.get("format") != "ELF":
        result["limitations"].append("not an ELF file (or too short to parse)")
        return result

    if rizin is None:
        result["analysis_tool"] = "elf-basic"
        result["limitations"].append("rizin not found; only ELF header was read")
        return result

    result["analysis_tool"] = "rizin"
    info = rizin_json(rizin, path, "ij") or {}
    bininfo = info.get("bin", {}) if isinstance(info, dict) else {}
    if bininfo:
        result["format"] = bininfo.get("class") or bininfo.get("bintype")
        result["arch"] = bininfo.get("machine") or bininfo.get("arch")
        result["bits"] = bininfo.get("bits")
        result["endian"] = bininfo.get("endian")
        result["stripped"] = bininfo.get("stripped")
        result["static"] = bininfo.get("static")
        result["pie"] = bininfo.get("pie")
    else:
        result["limitations"].append("rizin did not return binary info")

    sections = rizin_json(rizin, path, "iSj") or []
    if isinstance(sections, list):
        result["sections"] = len(sections)
        result["section_names"] = [s.get("name") for s in sections if isinstance(s, dict)][:40]
    else:
        result["limitations"].append("could not read section list")

    imports = rizin_json(rizin, path, "iij") or []
    exports = rizin_json(rizin, path, "iEj") or []
    if isinstance(imports, list):
        result["imports"] = len(imports)
        result["import_names"] = [i.get("name") for i in imports if isinstance(i, dict) and i.get("name")][:200]
    if isinstance(exports, list):
        result["exports"] = len(exports)
        result["export_names"] = [e.get("name") for e in exports if isinstance(e, dict) and e.get("name")][:200]

    symbols: list[dict[str, Any]] = []
    if result["size"] <= 100 * 1024 * 1024:
        raw_symbols = rizin_json(rizin, path, "isj") or []
        if isinstance(raw_symbols, list):
            symbols = [s for s in raw_symbols if isinstance(s, dict)]
    result["symbols"] = len(symbols)
    result["functions"] = sum(
        1
        for s in symbols
        if s.get("type") == "FUNC" and s.get("bind") in ("GLOBAL", "WEAK")
    )
    result["symbol_names"] = [s.get("name") for s in symbols if s.get("name")][:300]

    strings: list[str] = []
    if result["size"] <= DEFAULT_MAX_LIB_BYTES:
        raw_strings = rizin_json(rizin, path, "izj", timeout=180) or []
        if isinstance(raw_strings, list):
            seen: set[str] = set()
            for item in raw_strings:
                if not isinstance(item, dict):
                    continue
                s = clean_string(item.get("string"))
                if s and s not in seen:
                    seen.add(s)
                    strings.append(s)
    result["strings_kept"] = len(strings)
    result["strings_sample"] = strings[:80]

    lower = [s.lower() for s in strings]
    result["engine_hints"] = {
        "unity": sum(1 for s in lower if re.search(r"\bunity\b|il2cpp|libil2cpp", s)),
        "unreal": sum(1 for s in lower if re.search(r"unreal engine|ue[0-9]|uenative", s)),
        "godot": sum(1 for s in lower if re.search(r"\bgodot\b", s)),
        "cocos": sum(1 for s in lower if re.search(r"\bcocos\b", s)),
        "mono": sum(1 for s in lower if re.search(r"\bmono\b|ilemu|assembly-csharp", s)),
    }
    result["themes"] = {}
    for theme, pattern in THEME_PATTERNS.items():
        result["themes"][theme] = sum(1 for s in lower if re.search(pattern, s))

    result["version_hints"] = []
    versions = [
        ("Unity", r"Unity\s*v?([0-9]+\.[0-9]+\.[0-9]+[^\s\";)]*)"),
        ("Unreal", r"Unreal\s+Engine\s+([0-9]+)"),
        ("IW Engine", r"IW\s*[3-9](?:\.[0-9]+)?"),
        ("Godot", r"Godot[^\n]{0,40}?([0-9]+\.[0-9]+\.[0-9]+)"),
    ]
    for engine, pattern in versions:
        for s in strings[:5000]:
            m = re.search(pattern, s, re.I)
            if m:
                result["version_hints"].append({"engine": engine, "version": m.group(1)})
                break
    # de-dupe preserving order
    seen_v: set[tuple[str, str]] = set()
    result["version_hints"] = [
        v for v in result["version_hints"]
        if not (v["engine"], v["version"]) in seen_v and not seen_v.add((v["engine"], v["version"]))
    ]
    return result


def read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("truncated uleb128")
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 35:
            raise ValueError("uleb128 too long")


def parse_dex(data: bytes) -> dict[str, Any]:
    if len(data) < 112 or data[:4] != b"dex\n":
        raise ValueError("not a DEX file")
    string_ids_size = u32(data, 56)
    string_ids_off = u32(data, 60)
    type_ids_size = u32(data, 64)
    type_ids_off = u32(data, 68)
    method_ids_size = u32(data, 88)
    method_ids_off = u32(data, 92)
    field_ids_size = u32(data, 80)
    field_ids_off = u32(data, 84)
    class_defs_size = u32(data, 96)
    class_defs_off = u32(data, 100)

    def string_at(off: int) -> str:
        pos, _ = read_uleb128(data, off)
        end = data.find(b"\x00", pos)
        if end == -1:
            end = len(data)
        return data[pos:end].decode("utf-8", "replace")

    strings: list[str] = []
    for i in range(string_ids_size):
        off = u32(data, string_ids_off + i * 4)
        try:
            strings.append(string_at(off))
        except Exception:
            strings.append("")

    descriptors: list[str] = []
    for i in range(type_ids_size):
        idx = u32(data, type_ids_off + i * 4)
        descriptors.append(strings[idx] if 0 <= idx < len(strings) else "")

    classes: list[str] = []
    for i in range(class_defs_size):
        off = class_defs_off + i * 32
        if off + 32 > len(data):
            break
        class_idx = u32(data, off)
        if 0 <= class_idx < len(descriptors):
            classes.append(descriptors[class_idx])

    methods = 0
    for i in range(method_ids_size):
        off = method_ids_off + i * 8
        if off + 8 > len(data):
            break
        # class_idx u2, proto_idx u2, name_idx u4; count every entry
        methods += 1
    fields = 0
    for i in range(field_ids_size):
        off = field_ids_off + i * 8
        if off + 8 > len(data):
            break
        fields += 1

    packages: Counter[str] = Counter()
    for c in classes:
        if c.startswith("L") and c.endswith(";"):
            inner = c[1:-1]
            pkg = inner.split("/")[0] if "/" in inner else ""
            if pkg:
                packages[pkg] += 1
    return {
        "class_count": len(classes),
        "method_count": methods,
        "field_count": fields,
        "classes": classes[:2000],
        "top_packages": [{"package": p, "classes": n} for p, n in packages.most_common(30)],
    }


def analyze_dex(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    parsed = parse_dex(data)
    return {
        "path": path.name,
        "size": len(data),
        "sha256": sha256_bytes(data),
        "class_count": parsed["class_count"],
        "method_count": parsed["method_count"],
        "field_count": parsed["field_count"],
        "classes": parsed["classes"],
        "top_packages": parsed["top_packages"],
    }


def pe_clr_info(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"is_pe": False, "clr_present": False}
    if len(data) < 0x40 or data[:2] != b"MZ":
        return out
    out["is_pe"] = True
    try:
        e_lfanew = i32(data, 0x3C)
        if e_lfanew <= 0 or e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            out["limitations"] = ["MZ header but no PE signature"]
            return out
        coff = e_lfanew + 4
        num_sections = u16(data, coff + 2)
        size_opt = u16(data, coff + 16)
        opt = coff + 20
        if opt + size_opt > len(data):
            out["limitations"] = ["PE optional header out of range"]
            return out
        magic = u16(data, opt)
        if magic == 0x10B:
            data_dir_off = opt + 96
            num_dirs_off = opt + 92
        elif magic == 0x20B:
            data_dir_off = opt + 112
            num_dirs_off = opt + 108
        else:
            out["limitations"] = [f"unknown PE optional header magic 0x{magic:x}"]
            return out
        num_dirs = u32(data, num_dirs_off)
        out["pe_format"] = "PE32" if magic == 0x10B else "PE32+"
        out["pe_machine"] = u16(data, coff)
        if num_dirs <= 14 or data_dir_off + 15 * 8 > len(data):
            out["limitations"] = ["not enough data directories for CLR header"]
            return out
        clr_rva = u32(data, data_dir_off + 14 * 8)
        clr_size = u32(data, data_dir_off + 14 * 8 + 4)
        if clr_rva == 0:
            return out
        out["clr_present"] = True
        out["clr_cli_header_size"] = clr_size

        sec_start = opt + size_opt
        sections: list[tuple[str, int, int, int]] = []
        for i in range(num_sections):
            off = sec_start + i * 40
            if off + 40 > len(data):
                break
            name = data[off:off + 8].split(b"\x00", 1)[0].decode("utf-8", "replace")
            vsize = u32(data, off + 8)
            vaddr = u32(data, off + 12)
            raw_size = u32(data, off + 16)
            raw_ptr = u32(data, off + 20)
            sections.append((name, vaddr, vsize, raw_ptr, raw_size))

        def rva_to_off(rva: int) -> int | None:
            for _name, vaddr, vsize, raw_ptr, raw_size in sections:
                span = max(vsize, raw_size)
                if vaddr <= rva < vaddr + span:
                    return raw_ptr + (rva - vaddr)
            return None

        cli_off = rva_to_off(clr_rva)
        if cli_off is None or cli_off + 16 > len(data):
            out["limitations"] = ["CLR header RVA could not be mapped"]
            return out
        metadata_rva = u32(data, cli_off + 8)
        metadata_size = u32(data, cli_off + 12)
        out["cli_header"] = {"metadata_rva": metadata_rva, "metadata_size": metadata_size}
        md_off = rva_to_off(metadata_rva)
        if md_off is None or md_off + 16 > len(data):
            out["limitations"] = ["metadata RVA could not be mapped"]
            return out
        if data[md_off:md_off + 4] != b"BSJB":
            out["limitations"] = ["metadata root signature is not BSJB"]
            return out
        stream_count = u16(data, md_off + 12)
        streams: list[dict[str, Any]] = []
        p = md_off + 16
        for _ in range(min(stream_count, 32)):
            if p + 8 > len(data):
                break
            soff = u32(data, p)
            ssize = u32(data, p + 4)
            p += 8
            end = data.find(b"\x00", p)
            if end == -1:
                end = min(len(data), p + 64)
            name = data[p:end].decode("utf-8", "replace")
            p = end + 1
            p = (p + 3) & ~3
            streams.append({"name": name, "offset": soff, "size": ssize})
        out["metadata_streams"] = streams
        out["metadata_size"] = metadata_size
        return out
    except Exception as exc:
        out["limitations"] = [f"PE/CLR parse error: {exc}"]
        return out


def analyze_dotnet(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    info = pe_clr_info(data)
    info.update({"path": path.name, "size": len(data), "sha256": sha256_bytes(data)})
    if not info.get("clr_present"):
        info["limitations"] = info.get("limitations") or ["no CLR metadata directory found"]
    return info


def application_label(text: str) -> str | None:
    m = re.search(r"<application\b[^>]*?\bandroid:label\s*=\s*\"([^\"]*)\"", text, re.I)
    if m:
        return m.group(1)
    m = re.search(r"E: application\b(.*?)(?=\n\s*E: |\Z)", text, re.S)
    block = m.group(1) if m else text
    m = re.search(r":label\([^)]*\)=\s*(@?[^ \n\r]+)", block)
    if m:
        return m.group(1)
    m = re.search(r":label\([^)]*\)=\s*\"([^\"]*)\"", text)
    return m.group(1) if m else None


def parse_manifest_text(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"known": True, "source": "text"}
    m = re.search(r'package="([^"]+)"', text)
    if m:
        out["package"] = m.group(1)
    m = re.search(r"minSdkVersion[^=]*=\s*\"?(\d+)", text)
    if m:
        out["min_sdk"] = int(m.group(1))
    m = re.search(r"targetSdkVersion[^=]*=\s*\"?(\d+)", text)
    if m:
        out["target_sdk"] = int(m.group(1))
    label = application_label(text)
    if label:
        out["label"] = label
    return out


def analyze_manifest_apk(apk: Path, aapt2: str | None) -> dict[str, Any]:
    if aapt2:
        rc, out, _err = run_cmd(
            [aapt2, "dump", "xmltree", str(apk), "--file", "AndroidManifest.xml"],
            timeout=60,
            env=aapt2_env(),
        )
        if rc == 0:
            parsed = parse_manifest_text(out.decode("utf-8", "replace"))
            parsed["source"] = "aapt2"
            return parsed
    # Fallback: extract and parse plain XML if the APK stores a readable manifest.
    try:
        with zipfile.ZipFile(apk) as z:
            text = z.read("AndroidManifest.xml").decode("utf-8", "replace")
        if "<manifest" not in text.lower():
            return {"known": False, "reason": "manifest is binary XML and aapt2 failed"}
        return parse_manifest_text(text)
    except Exception as exc:
        return {"known": False, "reason": f"manifest parse failed: {exc}"}


def analyze_manifest_file(path: Path, aapt2: str | None) -> dict[str, Any]:
    if aapt2:
        rc, out, _err = run_cmd([aapt2, "dump", "xmltree", str(path), "AndroidManifest.xml"], timeout=60)
        if rc == 0:
            text = out.decode("utf-8", "replace")
            parsed = parse_manifest_text(text)
            parsed["source"] = "aapt2"
            return parsed
    try:
        text = path.read_text("utf-8", "replace")
        if "<manifest" not in text.lower():
            return {"known": False, "reason": "manifest is not readable XML and aapt2 failed"}
        return parse_manifest_text(text)
    except Exception as exc:
        return {"known": False, "reason": f"manifest parse failed: {exc}"}


def engine_from_names(names: Iterable[str]) -> dict[str, Any]:
    names = list(names)
    lower = [n.lower() for n in names]
    signals: list[dict[str, str]] = []

    def add(engine: str, evidence: str) -> None:
        signals.append({"engine": engine, "evidence": evidence})

    if any("libunreal.so" in n or n.endswith(".uasset") or n.endswith(".umap") for n in lower):
        add("Unreal", "Unreal native/asset marker")
    if any(n.endswith(".iwd") for n in lower):
        add("IW Engine", ".iwd IW interior-world data")
    if any(re.search(r"\biw[3-9](?:\.[0-9]+)?\b", n) for n in lower):
        add("IW Engine", "IW engine version marker")
    if any("libunity.so" in n for n in lower):
        add("Unity", "libunity.so")
    if any("libil2cpp.so" in n for n in lower):
        add("Unity", "libil2cpp.so")
    if any(n.endswith("global-metadata.dat") for n in lower):
        add("Unity", "global-metadata.dat")
    if any(n.endswith("assembly-csharp.dll") for n in lower):
        add("Unity", "Assembly-CSharp.dll")
    if any("libcocos" in n or n.endswith(".jsc") for n in lower):
        add("Cocos", "Cocos marker")
    if any("libgodot" in n or n.endswith(".pck") for n in lower):
        add("Godot", "Godot marker")

    # de-dupe identical engine/evidence pairs while preserving order
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, str]] = []
    for s in signals:
        key = (s["engine"], s["evidence"])
        if key not in seen:
            seen.add(key)
            unique.append(s)
    if not unique:
        return {"primary": "Custom/Unknown", "confidence": "low", "all": [], "signals": []}
    # prefer the first engine in ENGINE_ORDER that has a signal
    primary = next((e for e in ENGINE_ORDER if any(s["engine"] == e for s in unique)), unique[0]["engine"])
    confidence = "high" if len(unique) >= 2 else "medium"
    return {
        "primary": primary,
        "confidence": confidence,
        "all": [s["engine"] for s in unique],
        "signals": unique,
    }


def version_hints_from_native(native_libs: list[dict[str, Any]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for lib in native_libs:
        for v in lib.get("version_hints", []):
            key = (v["engine"], v["version"])
            if key not in seen:
                seen.add(key)
                out.append(v)
    return out


def aggregate_dex(dex_files: list[dict[str, Any]]) -> dict[str, Any]:
    classes: list[str] = []
    packages: Counter[str] = Counter()
    for f in dex_files:
        classes.extend(f.get("classes", []))
        for p in f.get("top_packages", []):
            packages[p["package"]] += p["classes"]
    return {
        "file_count": len(dex_files),
        "class_count": sum(f.get("class_count", 0) for f in dex_files),
        "method_count": sum(f.get("method_count", 0) for f in dex_files),
        "field_count": sum(f.get("field_count", 0) for f in dex_files),
        "classes": classes[:2000],
        "top_packages": [{"package": p, "classes": n} for p, n in packages.most_common(30)],
        "files": [
            {"path": f.get("path"), "size": f.get("size"), "class_count": f.get("class_count"), "method_count": f.get("method_count")}
            for f in dex_files
        ],
    }


def inventory_assets(names: list[str]) -> dict[str, Any]:
    assets = [n for n in names if n.startswith("assets/") or n.startswith("Assets/")]
    exts: Counter[str] = Counter()
    total = 0
    notable: list[str] = []
    for n in assets:
        ext = Path(n).suffix.lower() or "<none>"
        exts[ext] += 1
        if any(k in n.lower() for k in ("global-metadata", "resources.assets", ".bundle", ".unity3d", ".asset", ".uasset", ".umap", ".iwd")):
            notable.append(n)
    return {
        "file_count": len(assets),
        "extensions": [{"extension": e, "count": c} for e, c in exts.most_common(25)],
        "notable_paths": notable[:100],
    }


def jadx_env() -> dict[str, str]:
    env = os.environ.copy()
    if not env.get("JAVA_HOME"):
        candidates = [
            Path.home() / "usr" / "lib" / "jvm" / "java-21-openjdk",
            Path("/data/user/0/com.hm.ide/files/usr/lib/jvm/java-21-openjdk"),
        ]
        for c in candidates:
            if (c / "bin" / "java").is_file():
                env["JAVA_HOME"] = str(c)
                env["PATH"] = str(c / "bin") + ":" + env.get("PATH", "")
                break
    libdirs = [str(Path.home() / "usr" / "lib"), "/data/user/0/com.hm.ide/files/usr/lib"]
    existing = env.get("LD_LIBRARY_PATH")
    env["LD_LIBRARY_PATH"] = ":".join(libdirs + ([existing] if existing else []))
    return env


def find_jadx() -> str | None:
    candidates = [
        shutil.which("jadx"),
        str(Path.home() / "bin" / "jadx"),
        "/data/user/0/com.hm.ide/files/bin/jadx",
    ]
    for c in candidates:
        if c and Path(c).is_file() and os.access(c, os.X_OK):
            return c
    return None


def recover_dex(dex_paths: list[Path], out_dir: Path, timeout: int = DEFAULT_RECOVERY_TIMEOUT) -> dict[str, Any]:
    """Run JADX on extracted DEX files. Output is decompiled Java/Kotlin, not original source."""
    result: dict[str, Any] = {
        "status": "not-applicable",
        "dex_inputs": len(dex_paths),
        "output_dir": None,
        "java_files": 0,
        "java_bytes": 0,
        "exit_code": None,
        "stderr_sample": "",
        "reason": "",
        "limitations": [],
    }
    if not dex_paths:
        return result
    jadx = find_jadx()
    if not jadx:
        result["status"] = "skipped"
        result["reason"] = "jadx not found; install JADX to decompile DEX files"
        result["limitations"].append("No JADX executable was found, so no DEX decompilation was run.")
        return result

    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    result["output_dir"] = str(out_dir)
    cmd = [jadx, "-d", str(out_dir), "-r", "--no-debug-info", "--threads-count", "4", *[str(p) for p in dex_paths]]
    result["command"] = cmd
    rc, _out, err = run_cmd(cmd, timeout=timeout, env=jadx_env())
    result["exit_code"] = rc
    files = list(out_dir.rglob("*.java"))
    result["java_files"] = len(files)
    result["java_bytes"] = sum(p.stat().st_size for p in files)
    if files and rc == 0:
        result["status"] = "ok"
    elif files:
        result["status"] = "partial"
    elif rc == 124:
        result["status"] = "timeout"
    else:
        result["status"] = "failed"
    if err:
        result["stderr_sample"] = err.decode("utf-8", "replace")[-2000:]
    if result["status"] == "failed" or not files:
        result["reason"] = "JADX did not produce Java sources for the supplied DEX files"
        result["limitations"].append("DEX decompilation did not produce a usable source tree; see stderr_sample.")
    return result


def _safe_component(value: str, fallback: str, limit: int = 80) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("._")[:limit] or fallback
    if not re.match(r"[A-Za-z_]", safe):
        safe = "x_" + safe
    return safe


def recover_native(
    root: Path,
    native_libs: list[dict[str, Any]],
    rizin: Path | None,
    out_dir: Path,
    max_functions: int = DEFAULT_MAX_NATIVE_FUNCTIONS,
    timeout: int = 180,
) -> dict[str, Any]:
    """Inventory/disassemble functions with Rizin. This is disassembly, not original C++ source."""
    result: dict[str, Any] = {
        "status": "not-applicable",
        "mode": "rizin-disassembly",
        "is_source": False,
        "libs_analyzed": 0,
        "functions_recovered": 0,
        "output_dir": None,
        "limitations": [],
    }
    if not native_libs:
        return result
    if rizin is None:
        result["status"] = "skipped"
        result["reason"] = "rizin not found; only ELF headers were read"
        result["limitations"].append("No Rizin executable was found, so no native disassembly was run.")
        return result

    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    result["output_dir"] = str(out_dir)
    entries: list[dict[str, Any]] = []
    libs_done = 0
    failures: list[str] = []
    for lib in native_libs:
        p = root / lib.get("path", "")
        if not p.is_file():
            failures.append(f"missing native file: {lib.get('path')}")
            continue
        rc, raw, _err = run_cmd(
            [
                str(rizin), "-2", "-q", "-e", "scr.color=false",
                "-c", "aa", "-c", "aflj", str(p),
            ],
            timeout=timeout,
        )
        if rc != 0:
            failures.append(f"rizin function analysis failed for {lib.get('path')} (rc={rc})")
            continue
        fns = json_prefix(raw.decode("utf-8", "replace"))
        if not isinstance(fns, list) or not fns:
            failures.append(f"no functions found for {lib.get('path')}")
            continue

        def score(f: dict[str, Any]) -> tuple[int, int]:
            name = str(f.get("name") or "")
            important = 0 if re.match(r"^(entry0|thunk|sym\.imp|lcd?\.)", name) else 1
            try:
                size = int(f.get("size") or 0)
            except (TypeError, ValueError):
                size = 0
            return (important, -size)

        selected = sorted(fns, key=score, reverse=True)[:max_functions]
        libs_done += 1
        for f in selected:
            try:
                addr = int(f.get("offset") or f.get("addr") or 0)
            except (TypeError, ValueError):
                continue
            rc2, out2, _err2 = run_cmd(
                [str(rizin), "-2", "-q", "-e", "scr.color=false", "-c", "aa", "-c", f"pdf @ {addr}", str(p)],
                timeout=60,
            )
            if rc2 != 0 or not out2:
                continue
            name = str(f.get("name") or f"func_{addr:x}")
            rel = f"{_safe_component(lib.get('path', 'lib'), 'lib')}::{_safe_component(name, 'func')}@0x{addr:x}.asm"
            header = (
                f"; source: {lib.get('path')}\n"
                f"; function: {name}\n"
                f"; offset: 0x{addr:x}\n"
                f"; size: {f.get('size')}\n"
                f"; mode: Rizin disassembly (not original C++ source)\n\n"
            ).encode("utf-8")
            (out_dir / rel).write_bytes(header + out2)
            entries.append(
                {
                    "path": lib.get("path"),
                    "name": name,
                    "offset": addr,
                    "size": f.get("size"),
                    "mode": "rizin-disassembly",
                    "output": rel,
                }
            )

    result["libs_analyzed"] = libs_done
    result["functions_recovered"] = len(entries)
    result["status"] = "ok" if entries else ("partial" if libs_done else "failed")
    if failures:
        result["failures"] = failures[:20]
    if not entries:
        result["reason"] = "Rizin produced no function disassembly for the supplied libraries"
        result["limitations"].append("Native function boundaries or disassembly were unavailable; stripped/optimized libraries may be incomplete.")
    else:
        result["limitations"].append("Rizin disassembly is not original C++ source; optimized/inlined logic may be incomplete.")
    return result


def recover_managed(root: Path, managed: list[dict[str, Any]], out_dir: Path) -> dict[str, Any]:
    """Decompile .NET assemblies with ilspycmd when available; otherwise report the gap."""
    result: dict[str, Any] = {
        "status": "not-applicable",
        "managed_inputs": len(managed),
        "csharp_files": 0,
        "csharp_bytes": 0,
        "output_dir": None,
        "reason": "",
        "limitations": [],
    }
    if not managed:
        return result
    ilspy = shutil.which("ilspycmd")
    if not ilspy:
        result["status"] = "not-run"
        result["reason"] = "ilspycmd/ILSpy is not installed"
        result["limitations"].append("No ILSpy/ilspycmd executable was found, so no managed decompilation was run.")
        return result

    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    result["output_dir"] = str(out_dir)
    cs_files: list[Path] = []
    for dll in managed:
        p = root / dll.get("path", "")
        if not p.is_file():
            continue
        stem = _safe_component(Path(dll["path"]).stem, "assembly", 80)
        target = out_dir / stem
        rc, _out, err = run_cmd([ilspy, "-p", "-o", str(target), str(p)], timeout=300)
        if rc == 0:
            cs_files.extend(target.rglob("*.cs") if target.exists() else [])
        elif err:
            result["reason"] = f"ilspycmd failed for {dll.get('path')}: {err.decode('utf-8', 'replace')[-500:]}"
    result["csharp_files"] = len(cs_files)
    result["csharp_bytes"] = sum(p.stat().st_size for p in cs_files)
    result["status"] = "ok" if cs_files else ("partial" if result["reason"] else "failed")
    if not cs_files:
        result["reason"] = result["reason"] or "ILSpy did not produce C# sources for the supplied assemblies"
        result["limitations"].append("Managed decompilation is incomplete or unavailable.")
    return result


def _all_paths(result: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    paths.extend(str(lib.get("path")) for lib in result.get("native_libs", []) if lib.get("path"))
    paths.extend(str(p) for p in result.get("assets", {}).get("notable_paths", []))
    paths.extend(str(d.get("path")) for d in result.get("managed_assemblies", []) if d.get("path"))
    return paths


def _tool_available(names: list[str]) -> str | None:
    for n in names:
        if shutil.which(n):
            return n
    return None


def _engine_recovery(result: dict[str, Any]) -> dict[str, Any]:
    paths = "\n".join(_all_paths(result)).lower()
    il2cpp = any(marker in paths for marker in ("libil2cpp.so", "global-metadata.dat", "assembly-csharp.dll"))
    unreal = any(marker in paths for marker in ("libunreal.so", ".uasset", ".umap"))
    tool = _tool_available(["Cpp2IL", "Il2CppDumper", "il2cppdumper"])
    return {
        "unity_il2cpp": {
            "detected": il2cpp,
            "status": "tool-available" if (il2cpp and tool) else ("not-run" if il2cpp else "not-applicable"),
            "tool": tool,
            "reason": "Il2CppDumper/Cpp2IL was not available; IL2CPP structure is inventoried but C# was not reconstructed."
            if il2cpp and not tool else "",
        },
        "unreal": {
            "detected": unreal,
            "status": "inventory-only" if unreal else "not-applicable",
            "reason": "Unreal assets were inventoried; no UAsset/Blueprint decompilation tool was available."
            if unreal else "",
        },
    }


def build_recovery(
    root: Path,
    result: dict[str, Any],
    rizin: Path | None,
    recovery_dir: Path,
    max_native_functions: int = DEFAULT_MAX_NATIVE_FUNCTIONS,
) -> dict[str, Any]:
    dex_paths = [
        root / e["path"]
        for e in result.get("dex", {}).get("files", [])
        if e.get("path") and (root / e["path"]).is_file()
    ]
    engine = _engine_recovery(result)
    return {
        "requested": True,
        "dex": recover_dex(dex_paths, recovery_dir / "java"),
        "native": recover_native(root, result.get("native_libs", []), rizin, recovery_dir / "native", max_native_functions),
        "managed": recover_managed(root, result.get("managed_assemblies", []), recovery_dir / "managed"),
        "unity_il2cpp": engine["unity_il2cpp"],
        "unreal": engine["unreal"],
        "limitations": [
            "JADX output is decompiled Java/Kotlin, not original source.",
            "Rizin output is disassembly, not original C++ source.",
            "IL2CPP/Unreal engine-specific recovery is not fully implemented; markers/assets are inventoried.",
        ],
    }


def reconstruction_status(result: dict[str, Any]) -> dict[str, Any]:
    """Describe what this run actually produced, without turning it into a fake 95% score."""
    rec = result.get("recovery") or {}
    dex_rec = rec.get("dex") or {}
    native_rec = rec.get("native") or {}
    native_libs = result.get("native_libs", [])
    dex = result.get("dex", {})
    java_files = int(dex_rec.get("java_files", 0) or 0)
    disassembled = int(native_rec.get("functions_recovered", 0) or 0)
    symbol_functions = sum(int(lib.get("functions", 0) or 0) for lib in native_libs)
    modules = int(result.get("blueprint", {}).get("module_count", 0) or 0)
    confidence = result.get("engine", {}).get("confidence", "low")
    if confidence == "high":
        engine_level = "high"
    elif confidence == "medium":
        engine_level = "medium"
    else:
        engine_level = "low"
    if disassembled:
        native_level = "partial (Rizin disassembly)"
    elif symbol_functions:
        native_level = "partial (symbols only)"
    elif rec:
        native_level = "not requested" if not rec.get("requested") else "none"
    else:
        native_level = "none"
    if java_files:
        source_level = f"partial (DEX decompiled: {java_files} Java/Kotlin files)"
    elif rec and rec.get("requested"):
        source_level = "none for this target"
    else:
        source_level = "not requested"
    structure_level = "high" if confidence == "high" and (native_libs or dex.get("file_count")) else ("medium" if confidence == "medium" else "low")
    return {
        "engine_identification": {
            "level": engine_level,
            "engine": result.get("engine", {}).get("primary", "Unknown"),
            "confidence": confidence,
        },
        "structure_inventory": {
            "level": structure_level,
            "modules": modules,
            "native_libs": len(native_libs),
            "dex_classes": int(dex.get("class_count", 0) or 0),
            "asset_files": int(result.get("counts", {}).get("assets", 0) or 0),
        },
        "native_function_structure": {
            "level": native_level,
            "disassembled_functions": disassembled,
            "symbol_functions": symbol_functions,
            "mode": native_rec.get("mode", "none") if rec else "none",
        },
        "source_recovery": {
            "level": source_level,
            "java_files": java_files,
            "original_source": False,
            "note": "DEX/Java decompilation and native disassembly are not original source.",
        },
        "behavior": {
            "level": "not attempted",
            "note": "Static-only analysis; no runtime tracing or server logic.",
        },
        "rebuild": {
            "level": "blueprint/placeholder",
            "note": "Generated scaffold is not a working clone or recovered implementation.",
        },
        "caveat": "These are maturity levels for this run, not a claim of 95% whole-engine reconstruction.",
    }


def analyze_tree(
    root: Path,
    names: list[str],
    kind: str,
    label: str,
    rizin: Path | None,
    aapt2: str | None,
    max_native_libs: int = DEFAULT_MAX_NATIVE_LIBS,
    max_dex_files: int = DEFAULT_MAX_DEX_FILES,
    max_managed: int = DEFAULT_MAX_MANAGED,
    sizes: dict[str, int] | None = None,
    recover: bool = False,
    recovery_dir: Path | None = None,
    max_native_functions: int = DEFAULT_MAX_NATIVE_FUNCTIONS,
) -> dict[str, Any]:
    files = [n for n in names if n and not n.endswith("/")]
    lower = [n.lower() for n in files]

    native_names = [n for n in files if n.lower().endswith(".so")]
    # Prioritize engine libraries, then largest files.
    priority = {"libunity.so": 0, "libil2cpp.so": 1, "libunreal.so": 2, "libgodot.so": 3, "libcocos2d.so": 4}
    def native_key(n: str) -> tuple[int, int]:
        base = PurePosixPath(n).name.lower()
        return (priority.get(base, 99), -size_of(root, n, sizes))
    native_names = sorted(set(native_names), key=native_key)[:max_native_libs]

    dex_names = sorted([n for n in files if n.lower().endswith(".dex")])[:max_dex_files]
    managed_names = sorted(
        [n for n in files if n.lower().endswith(".dll") and ("managed" in n.lower() or n.lower().endswith("assembly-csharp.dll"))]
    )[:max_managed]

    native_libs: list[dict[str, Any]] = []
    for n in native_names:
        p = root / n
        if not p.is_file():
            continue
        lib = analyze_native(p, rizin)
        lib["path"] = n
        native_libs.append(lib)

    dex_files: list[dict[str, Any]] = []
    for n in dex_names:
        p = root / n
        if p.is_file():
            try:
                d = analyze_dex(p)
                d["path"] = n
                dex_files.append(d)
            except Exception as exc:
                dex_files.append({"path": n, "size": p.stat().st_size, "error": str(exc)})

    managed: list[dict[str, Any]] = []
    for n in managed_names:
        p = root / n
        if p.is_file():
            try:
                d = analyze_dotnet(p)
                d["path"] = n
                managed.append(d)
            except Exception as exc:
                managed.append({"path": n, "size": p.stat().st_size, "error": str(exc)})

    manifest_name = "AndroidManifest.xml" if "AndroidManifest.xml" in files else None
    manifest: dict[str, Any] = {"known": False, "reason": "AndroidManifest.xml not found"}
    if manifest_name:
        manifest = analyze_manifest_file(root / manifest_name, aapt2)

    engine = engine_from_names(files)
    engine["versions"] = version_hints_from_native(native_libs)

    assets = inventory_assets(files)
    # Sum asset sizes from the archive/table without extracting everything.
    total_asset_bytes = 0
    for n in files:
        if n.startswith("assets/") or n.startswith("Assets/"):
            total_asset_bytes += size_of(root, n, sizes)
    assets["total_bytes"] = total_asset_bytes

    themes = Counter()
    for lib in native_libs:
        for theme, count in lib.get("themes", {}).items():
            if count:
                themes[theme] += count

    modules: list[dict[str, str]] = []
    seen_modules: set[str] = set()

    def add_module(name: str, module_kind: str, source: str) -> None:
        name = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_") or "module"
        if name in seen_modules:
            return
        seen_modules.add(name)
        modules.append({"name": name, "kind": module_kind, "source": source})

    for lib in native_libs:
        base = PurePosixPath(lib["path"]).name
        if base.startswith("lib"):
            base = base[3:]
        if base.endswith(".so"):
            base = base[:-3]
        add_module(f"native_{base}", "native-library", lib["path"])
    for dll in managed:
        base = PurePosixPath(dll["path"]).stem
        add_module(f"managed_{base}", "managed-assembly", dll["path"])
    for n in files:
        if n.startswith("assets/bin/Data/") or n.startswith("Assets/Bin/Data/"):
            add_module("unity_data", "asset-bundle", n)
            break
    for pkg in aggregate_dex(dex_files).get("top_packages", [])[:10]:
        add_module("script_" + re.sub(r"[^A-Za-z0-9_]", "_", pkg["package"]), "script-package", pkg["package"])

    blueprint = {
        "engine": engine["primary"],
        "engine_confidence": engine["confidence"],
        "modules": modules[:100],
        "module_count": len(modules[:100]),
        "api_surface": {
            "native_exports": sum(lib.get("exports", 0) for lib in native_libs),
            "native_imports": sum(lib.get("imports", 0) for lib in native_libs),
            "symbols": sum(lib.get("symbols", 0) for lib in native_libs),
            "function_symbols": sum(lib.get("functions", 0) for lib in native_libs),
            "sample_exports": [n for lib in native_libs for n in lib.get("export_names", [])[:20]][:100],
        },
        "themes": dict(themes.most_common()),
        "data_flow": dict(themes.most_common()),
        "unknowns": [
            "Original source code is not present in an APK; generated scaffold is not recovered source.",
            "Server-side logic, netcode, anti-cheat, and editorial/asset content are not in the APK.",
            "Native function semantics require dynamic analysis or manual review; only structure, symbols, imports/exports, and strings are indexed.",
            "Asset unpacking/decompression and deep format parsing were not performed unless a specific parser is added.",
            "Stripped or optimized binaries may have incomplete function boundaries and names.",
        ],
    }

    result = {
        "kind": kind,
        "label": label,
        "file_count": len(files),
        "engine": engine,
        "manifest": manifest,
        "counts": {
            "files": len(files),
            "native_libs": len(native_libs),
            "dex_files": len(dex_files),
            "classes": sum(d.get("class_count", 0) for d in dex_files if "class_count" in d),
            "methods": sum(d.get("method_count", 0) for d in dex_files if "method_count" in d),
            "managed_assemblies": len(managed),
            "assets": assets["file_count"],
            "asset_bytes": total_asset_bytes,
        },
        "native_libs": native_libs,
        "dex": aggregate_dex(dex_files) if dex_files else {"file_count": 0, "class_count": 0, "method_count": 0, "field_count": 0, "classes": [], "top_packages": [], "files": []},
        "managed_assemblies": managed,
        "assets": assets,
        "blueprint": blueprint,
        "limitations": [
            "Static analysis only: no app runtime, dynamic tracing, or server traffic.",
            "Large native libraries may be analyzed partially if rizin times out or hits size limits.",
            "This is a reconstruction blueprint, not a playable clone and not original source code.",
        ],
    }
    if recover:
        result["recovery"] = build_recovery(
            root,
            result,
            rizin,
            recovery_dir or Path("recovered"),
            max_native_functions=max_native_functions,
        )
    result["reconstruction"] = reconstruction_status(result)
    return result


def analyze_apk(
    apk: Path,
    rizin: Path | None,
    aapt2: str | None,
    max_native_libs: int,
    max_dex_files: int,
    max_managed: int,
    recover: bool = False,
    recovery_dir: Path | None = None,
    max_native_functions: int = DEFAULT_MAX_NATIVE_FUNCTIONS,
) -> dict[str, Any]:
    with zipfile.ZipFile(apk) as z:
        names = z.namelist()
        files = [n for n in names if not n.endswith("/")]
        sizes = {n: z.getinfo(n).file_size for n in files}
        with tempfile.TemporaryDirectory(prefix="reweave-apk-") as td:
            root = Path(td)
            # Extract the parts we need for analysis.
            for n in files:
                low = n.lower()
                if low.endswith(".so") or low.endswith(".dex") or low.endswith(".dll") or n == "AndroidManifest.xml":
                    target = root / n
                    target.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        target.write_bytes(z.read(n))
                    except Exception:
                        pass
            # Cap extraction size: skip anything absurd (but names remain for inventory).
            result = analyze_tree(
                root,
                names,
                "apk",
                apk.name,
                rizin,
                aapt2,
                max_native_libs=max_native_libs,
                max_dex_files=max_dex_files,
                max_managed=max_managed,
                sizes=sizes,
                recover=recover,
                recovery_dir=recovery_dir,
                max_native_functions=max_native_functions,
            )
            result["manifest"] = analyze_manifest_apk(apk, aapt2)
    result["target"] = {
        "path": str(apk.resolve()),
        "kind": "apk",
        "size": apk.stat().st_size,
        "sha256": sha256_file(apk),
        "entry_count": len(files),
    }
    result["file_count"] = len(files)
    return result


def analyze_source(
    root: Path,
    rizin: Path | None,
    aapt2: str | None,
    max_native_libs: int,
    max_dex_files: int,
    max_managed: int,
    recover: bool = False,
    recovery_dir: Path | None = None,
    max_native_functions: int = DEFAULT_MAX_NATIVE_FUNCTIONS,
) -> dict[str, Any]:
    names: list[str] = []
    skip_dirs = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".build", "build", "dist", ".gradle", "Pods"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                names.append(str(p.relative_to(root)))
            except ValueError:
                names.append(str(p))
            if len(names) >= 50000:
                break
        if len(names) >= 50000:
            break
    # Avoid treating build output as the source root's entire file set for engine markers.
    result = analyze_tree(
        root,
        names,
        "source",
        root.name,
        rizin,
        aapt2,
        max_native_libs=max_native_libs,
        max_dex_files=max_dex_files,
        max_managed=max_managed,
        recover=recover,
        recovery_dir=recovery_dir,
        max_native_functions=max_native_functions,
    )
    build_files = [n for n in names if Path(n).name.lower() in {
        "cmakelists.txt", "makefile", "gnumakefile", "build.gradle", "build.gradle.kts",
        "settings.gradle", "settings.gradle.kts", "pom.xml", "package.json", "meson.build",
        "cargo.toml", "premake5.lua", "wscript", "sconstruct",
    } or n.lower().endswith((".vcxproj", ".sln", ".csproj", ".fsproj"))]
    result["build_files"] = sorted(build_files)[:100]
    result["source_tree"] = {"root": str(root.resolve()), "scanned_files": len(names)}
    result["target"] = {
        "path": str(root.resolve()),
        "kind": "source",
        "size": sum(p.stat().st_size for p in root.rglob("*") if p.is_file()),
        "sha256": None,
        "entry_count": len(names),
    }
    return result


def detect_kind(target: Path) -> str:
    if target.is_file() and target.suffix.lower() in {".apk", ".apks", ".zip"}:
        return "archive"
    if target.is_dir():
        if (target / "AndroidManifest.xml").exists() or (target / "lib").exists() or (target / "assets" / "bin" / "Data").exists():
            return "extracted"
        return "source"
    return "unknown"


def analyze_target(
    target: Path,
    rizin: Path | None,
    aapt2: str | None,
    max_native_libs: int,
    max_dex_files: int,
    max_managed: int,
    deep: bool,
    recover: bool = False,
    recovery_dir: Path | None = None,
    max_native_functions: int = DEFAULT_MAX_NATIVE_FUNCTIONS,
) -> dict[str, Any]:
    if not target.exists():
        raise FileNotFoundError(str(target))
    kind = detect_kind(target)
    if kind == "archive":
        return analyze_apk(
            target,
            rizin,
            aapt2,
            max_native_libs,
            max_dex_files,
            max_managed,
            recover=recover,
            recovery_dir=recovery_dir,
            max_native_functions=max_native_functions,
        )
    if kind == "extracted":
        names: list[str] = []
        for dirpath, _dirnames, filenames in os.walk(target):
            for fn in filenames:
                p = Path(dirpath) / fn
                try:
                    names.append(str(p.relative_to(target)))
                except ValueError:
                    names.append(str(p))
        result = analyze_tree(
            target,
            names,
            "apk",
            target.name,
            rizin,
            aapt2,
            max_native_libs,
            max_dex_files,
            max_managed,
            recover=recover,
            recovery_dir=recovery_dir,
            max_native_functions=max_native_functions,
        )
        result["target"] = {
            "path": str(target.resolve()),
            "kind": "extracted_apk",
            "size": sum(p.stat().st_size for p in target.rglob("*") if p.is_file()),
            "sha256": None,
            "entry_count": len(names),
        }
        return result
    if kind == "source":
        return analyze_source(
            target,
            rizin,
            aapt2,
            max_native_libs,
            max_dex_files,
            max_managed,
            recover=recover,
            recovery_dir=recovery_dir,
            max_native_functions=max_native_functions,
        )
    raise ValueError(f"unsupported target: {target}")


def render_mermaid(result: dict[str, Any]) -> str:
    engine = result.get("engine", {}).get("primary", "Unknown")
    lines = ["graph TB", f'  apk["Target: {result.get("target", {}).get("path", "unknown")}"]', f'  engine["Engine: {engine}"]']
    lines.append("  apk --> engine")
    for i, lib in enumerate(result.get("native_libs", [])[:12]):
        label = PurePosixPath(lib.get("path", "lib")).name
        lines.append(f'  lib{i}["Native: {label}"]')
        lines.append(f"  engine --> lib{i}")
    for i, pkg in enumerate(result.get("dex", {}).get("top_packages", [])[:10]):
        lines.append(f'  dex{i}["DEX package: {pkg.get("package", "")}"]')
        lines.append(f"  engine --> dex{i}")
    lines.append('  note["Blueprint only - original source not recovered"]')
    lines.append("  engine --> note")
    return "\n".join(lines) + "\n"


def render_recovery_md(result: dict[str, Any]) -> str:
    rec = result.get("recovery")
    rp = result.get("reconstruction") or {}
    lines = ["# Recovery report", ""]
    if rp:
        lines.append("## Reconstruction maturity")
        lines.append("")
        lines.append("| Area | Level | Note |")
        lines.append("|---|---|---|")
        lines.append(f"| Engine identification | {rp.get('engine_identification', {}).get('level', 'unknown')} | {rp.get('engine_identification', {}).get('engine', 'Unknown')} / {rp.get('engine_identification', {}).get('confidence', 'low')} confidence |")
        lines.append(f"| Structure inventory | {rp.get('structure_inventory', {}).get('level', 'unknown')} | {rp.get('structure_inventory', {}).get('modules', 0)} modules, {rp.get('structure_inventory', {}).get('native_libs', 0)} native libs, {rp.get('structure_inventory', {}).get('dex_classes', 0)} DEX classes |")
        lines.append(f"| Native function structure | {rp.get('native_function_structure', {}).get('level', 'unknown')} | {rp.get('native_function_structure', {}).get('disassembled_functions', 0)} disassembled / {rp.get('native_function_structure', {}).get('symbol_functions', 0)} symbol functions |")
        lines.append(f"| Source recovery | {rp.get('source_recovery', {}).get('level', 'unknown')} | {rp.get('source_recovery', {}).get('java_files', 0)} Java/Kotlin files; original_source={str(rp.get('source_recovery', {}).get('original_source', False)).lower()} |")
        lines.append(f"| Behavior | {rp.get('behavior', {}).get('level', 'unknown')} | {rp.get('behavior', {}).get('note', '')} |")
        lines.append(f"| Rebuild | {rp.get('rebuild', {}).get('level', 'unknown')} | {rp.get('rebuild', {}).get('note', '')} |")
        lines.append("")
        lines.append(f"_{rp.get('caveat', '')}_")
        lines.append("")
    if not rec or not rec.get("requested"):
        lines.append("Recovery mode was not requested for this scan. No decompiled source or disassembly outputs were produced.")
        lines.append("")
        lines.append("Use `reweave scan ... --recover` to run the available recovery stages.")
        return "\n".join(lines) + "\n"

    dex = rec.get("dex", {})
    native = rec.get("native", {})
    managed = rec.get("managed", {})
    il2cpp = rec.get("unity_il2cpp", {})
    unreal = rec.get("unreal", {})
    lines.append("## What was run")
    lines.append("")
    lines.append(f"- DEX: `{dex.get('status', 'unknown')}`" + (f" — {dex.get('java_files', 0)} Java/Kotlin files, {human_size(dex.get('java_bytes', 0))}" if dex.get("java_files") else "") + (f" (exit {dex.get('exit_code')})" if dex.get("exit_code") is not None else ""))
    if dex.get("reason"):
        lines.append(f"  - {dex['reason']}")
    lines.append(f"- Native: `{native.get('status', 'unknown')}` via {native.get('mode', 'n/a')} — {native.get('functions_recovered', 0)} functions from {native.get('libs_analyzed', 0)} libraries")
    if native.get("reason"):
        lines.append(f"  - {native['reason']}")
    lines.append(f"- Managed .NET: `{managed.get('status', 'unknown')}` — {managed.get('csharp_files', 0)} C# files")
    if managed.get("reason"):
        lines.append(f"  - {managed['reason']}")
    lines.append(f"- Unity IL2CPP: `{il2cpp.get('status', 'unknown')}`" + (" (detected)" if il2cpp.get("detected") else " (not detected)"))
    if il2cpp.get("reason"):
        lines.append(f"  - {il2cpp['reason']}")
    lines.append(f"- Unreal: `{unreal.get('status', 'unknown')}`" + (" (detected)" if unreal.get("detected") else " (not detected)"))
    if unreal.get("reason"):
        lines.append(f"  - {unreal['reason']}")
    lines.append("")
    lines.append("## What is available")
    lines.append("")
    if dex.get("java_files"):
        lines.append(f"- Decompiled Java/Kotlin sources: `recovered/java` ({dex.get('java_files', 0)} files, {human_size(dex.get('java_bytes', 0))}). This is decompiled code, not original source.")
    else:
        lines.append("- Decompiled Java/Kotlin sources: none produced.")
    if native.get("functions_recovered"):
        lines.append(f"- Rizin function disassembly: `recovered/native` ({native.get('functions_recovered', 0)} functions). This is disassembly, not C++ source.")
    else:
        lines.append("- Rizin function disassembly: none produced.")
    if managed.get("csharp_files"):
        lines.append(f"- Decompiled C#: `recovered/managed` ({managed.get('csharp_files', 0)} files). This is decompiled code, not original source.")
    else:
        lines.append("- Decompiled C#: none produced.")
    lines.append("")
    lines.append("## What is not recovered")
    lines.append("")
    lines.append("- Original source files, build systems, comments, and developer logic are not directly present in an APK.")
    lines.append("- Optimized/stripped native code may not map cleanly back to original functions or source lines.")
    lines.append("- Server-side logic, netcode, anti-cheat, and assets are not in the APK.")
    lines.append("- IL2CPP/Unreal engine-specific reconstruction is not fully implemented; those paths are inventoried or reported as not-run.")
    lines.append("")
    lines.append("## Limitations")
    lines.append("")
    for item in rec.get("limitations", []):
        lines.append(f"- {item}")
    for section in (dex, native, managed):
        for item in section.get("limitations", []):
            if item not in lines:
                lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines) + "\n"


def render_markdown(result: dict[str, Any]) -> str:
    engine = result.get("engine", {})
    target = result.get("target", {})
    counts = result.get("counts", {})
    lines: list[str] = []
    lines.append(f"# {TOOL} reconstruction report")
    lines.append("")
    lines.append(f"- Generated: `{result.get('tool', {}).get('generated_at', '')}`")
    lines.append(f"- Tool: `{TOOL} {result.get('tool', {}).get('version', '')}`")
    lines.append(f"- Target: `{target.get('path', '')}`")
    lines.append(f"- Target kind: `{target.get('kind', result.get('kind', ''))}`")
    lines.append(f"- Engine: **{engine.get('primary', 'Unknown')}** ({engine.get('confidence', 'low')} confidence)")
    lines.append("")
    lines.append("")
    rp = result.get("reconstruction") or {}
    if rp:
        lines.append("## Reconstruction maturity")
        lines.append("")
        lines.append("| Area | Level | Note |")
        lines.append("|---|---|---|")
        lines.append(f"| Engine identification | {rp.get('engine_identification', {}).get('level', 'unknown')} | {rp.get('engine_identification', {}).get('engine', 'Unknown')} / {rp.get('engine_identification', {}).get('confidence', 'low')} confidence |")
        lines.append(f"| Structure inventory | {rp.get('structure_inventory', {}).get('level', 'unknown')} | {rp.get('structure_inventory', {}).get('modules', 0)} modules, {rp.get('structure_inventory', {}).get('native_libs', 0)} native libs, {rp.get('structure_inventory', {}).get('dex_classes', 0)} DEX classes |")
        lines.append(f"| Native function structure | {rp.get('native_function_structure', {}).get('level', 'unknown')} | {rp.get('native_function_structure', {}).get('disassembled_functions', 0)} disassembled / {rp.get('native_function_structure', {}).get('symbol_functions', 0)} symbol functions |")
        lines.append(f"| Source recovery | {rp.get('source_recovery', {}).get('level', 'unknown')} | {rp.get('source_recovery', {}).get('java_files', 0)} Java/Kotlin files; original_source={str(rp.get('source_recovery', {}).get('original_source', False)).lower()} |")
        lines.append(f"| Behavior | {rp.get('behavior', {}).get('level', 'unknown')} | {rp.get('behavior', {}).get('note', '')} |")
        lines.append(f"| Rebuild | {rp.get('rebuild', {}).get('level', 'unknown')} | {rp.get('rebuild', {}).get('note', '')} |")
        lines.append("")
        lines.append(f"_{rp.get('caveat', '')}_")
        lines.append("")
    lines.append("## What this is and is not")
    lines.append("")
    lines.append("This is a **reconstruction blueprint**: an inventory and structural map of what can be inferred from the shipped artifacts. It is not original source code, a decompiled program, or a playable clone. Generated scaffold files are placeholders, not recovered implementations.")
    lines.append("")
    lines.append("## Engine fingerprint")
    lines.append("")
    lines.append("| Engine | Evidence |")
    lines.append("|---|---|")
    for s in engine.get("signals", []):
        lines.append(f"| {s.get('engine')} | {s.get('evidence')} |")
    if not engine.get("signals"):
        lines.append("| - | No engine-specific marker found |")
    if engine.get("all"):
        lines.append("")
        lines.append(f"Detected engines: {', '.join(engine.get('all', []))}")
    if engine.get("versions"):
        lines.append("")
        lines.append("Version hints: " + "; ".join(f"{v['engine']} {v['version']}" for v in engine["versions"]))
    lines.append("")
    lines.append("## Inventory")
    lines.append("")
    lines.append("| Item | Count / value |")
    lines.append("|---|---|")
    lines.append(f"| Files/entries | {counts.get('files', result.get('file_count', 0))} |")
    lines.append(f"| Native libraries analyzed | {counts.get('native_libs', 0)} |")
    lines.append(f"| DEX files analyzed | {counts.get('dex_files', 0)} |")
    lines.append(f"| DEX classes / methods | {counts.get('classes', 0)} / {counts.get('methods', 0)} |")
    lines.append(f"| Managed assemblies | {counts.get('managed_assemblies', 0)} |")
    lines.append(f"| Asset files | {counts.get('assets', 0)} ({human_size(counts.get('asset_bytes', 0))}) |")
    lines.append("")
    manifest = result.get("manifest", {})
    if manifest.get("known"):
        lines.append("## Manifest")
        lines.append("")
        lines.append(f"- Package: `{manifest.get('package', 'unknown')}`")
        if manifest.get("min_sdk") is not None:
            lines.append(f"- minSdk: `{manifest['min_sdk']}`")
        if manifest.get("target_sdk") is not None:
            lines.append(f"- targetSdk: `{manifest['target_sdk']}`")
        if manifest.get("label"):
            lines.append(f"- Label: `{manifest['label']}`")
        lines.append("")
    lines.append("## Native libraries")
    lines.append("")
    lines.append("| Library | Size | Arch | Stripped | Sections | Imports | Exports | Functions | Strings |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for lib in result.get("native_libs", []):
        lines.append(
            f"| `{lib.get('path')}` | {human_size(lib.get('size'))} | {lib.get('arch', lib.get('machine', '?'))} | "
            f"{lib.get('stripped', '?')} | {lib.get('sections', '?')} | {lib.get('imports', '?')} | "
            f"{lib.get('exports', '?')} | {lib.get('functions', '?')} | {lib.get('strings_kept', '?')} |"
        )
    if not result.get("native_libs"):
        lines.append("| - | - | - | - | - | - | - | - | - |")
    lines.append("")
    lines.append("### Native notes")
    lines.append("")
    for lib in result.get("native_libs", [])[:12]:
        hints = lib.get("engine_hints", {})
        active = {k: v for k, v in hints.items() if v}
        themes = {k: v for k, v in lib.get("themes", {}).items() if v}
        bits = []
        if active:
            bits.append("engine hints: " + ", ".join(f"{k}={v}" for k, v in active.items()))
        if themes:
            bits.append("themes: " + ", ".join(f"{k}={v}" for k, v in list(themes.items())[:8]))
        if lib.get("version_hints"):
            bits.append("versions: " + "; ".join(f"{v['engine']} {v['version']}" for v in lib["version_hints"]))
        if lib.get("limitations"):
            bits.append("limitations: " + "; ".join(lib["limitations"]))
        lines.append(f"- `{lib.get('path')}`: " + ("; ".join(bits) if bits else "no notable hints"))
    lines.append("")
    lines.append("## Scripts / managed assemblies")
    lines.append("")
    dex = result.get("dex", {})
    lines.append(f"- DEX files: {dex.get('file_count', 0)}; classes: {dex.get('class_count', 0)}; methods: {dex.get('method_count', 0)}; fields: {dex.get('field_count', 0)}")
    if dex.get("top_packages"):
        lines.append("- Top DEX packages: " + ", ".join(f"`{p['package']}` ({p['classes']})" for p in dex["top_packages"][:10]))
    if result.get("managed_assemblies"):
        lines.append("- Managed assemblies:")
        for dll in result["managed_assemblies"]:
            lines.append(f"  - `{dll.get('path')}`: CLR={'yes' if dll.get('clr_present') else 'no'}, streams={len(dll.get('metadata_streams', []))}")
    else:
        lines.append("- No managed assemblies were identified.")
    lines.append("")
    lines.append("## Recovery")
    lines.append("")
    rec = result.get("recovery")
    if rec and rec.get("requested"):
        dex = rec.get("dex", {})
        native = rec.get("native", {})
        managed = rec.get("managed", {})
        il2cpp = rec.get("unity_il2cpp", {})
        lines.append(f"- DEX/JADX: `{dex.get('status', 'unknown')}`" + (f" — {dex.get('java_files', 0)} Java/Kotlin files" if dex.get("java_files") else ""))
        lines.append(f"- Native/Rizin: `{native.get('status', 'unknown')}` — {native.get('functions_recovered', 0)} disassembled functions from {native.get('libs_analyzed', 0)} libraries")
        lines.append(f"- Managed/.NET: `{managed.get('status', 'unknown')}` — {managed.get('csharp_files', 0)} C# files")
        lines.append(f"- Unity IL2CPP: `{il2cpp.get('status', 'unknown')}`" + (" (detected)" if il2cpp.get("detected") else " (not detected)"))
        lines.append("- Full details and output paths: `RECOVERY.md`")
    else:
        lines.append("Recovery mode was not requested. Run with `--recover` to generate decompiled Java/Kotlin (JADX) and native function disassembly (Rizin) under `recovered/`.")
    lines.append("")
    lines.append("## Reconstruction blueprint")
    lines.append("")
    bp = result.get("blueprint", {})
    lines.append(f"- Modules/surfaces mapped: {bp.get('module_count', 0)}")
    lines.append(f"- Native exports/imports: {bp.get('api_surface', {}).get('native_exports', 0)} / {bp.get('api_surface', {}).get('native_imports', 0)}")
    lines.append(f"- Function symbols: {bp.get('api_surface', {}).get('function_symbols', 0)}")
    if bp.get("modules"):
        lines.append("")
        lines.append("| Module | Kind | Source |")
        lines.append("|---|---|---|")
        for m in bp["modules"][:60]:
            lines.append(f"| `{m.get('name')}` | {m.get('kind')} | `{m.get('source')}` |")
    lines.append("")
    lines.append("## What was not recovered")
    lines.append("")
    for item in bp.get("unknowns", []) + result.get("limitations", []):
        lines.append(f"- {item}")
    lines.append("")
    lines.append("## Confidence and evidence")
    lines.append("")
    lines.append("Findings are labeled by the artifact that produced them: file markers, binary structure, imports/exports, symbols, and strings. Anything not observed is listed as unknown. Rizin output is static; no runtime behavior was executed.")
    lines.append("")
    lines.append("## Next steps")
    lines.append("")
    lines.append("1. Review `report.json` for exact counts and evidence.")
    lines.append("2. Use `rebuild/ARCHITECTURE.md` and the module stubs as a work plan.")
    lines.append("3. For any module you intend to implement, obtain the rights/license and do independent design; do not copy recovered code.")
    lines.append("4. Add dynamic analysis or runtime instrumentation only where permitted and safe.")
    lines.append("")
    return "\n".join(lines) + "\n"


def write_scaffold(out: Path, result: dict[str, Any]) -> None:
    rebuild = out / "rebuild"
    modules_dir = rebuild / "src" / "modules"
    modules_dir.mkdir(parents=True, exist_ok=True)
    (rebuild / "tests").mkdir(parents=True, exist_ok=True)

    modules = result.get("blueprint", {}).get("modules", [])
    cpp_files: list[str] = []
    for i, m in enumerate(modules[:100]):
        safe = re.sub(r"[^A-Za-z0-9_]", "_", m.get("name", "module"))[:60] or f"module_{i}"
        # Make it a valid C identifier and unique-ish.
        if not re.match(r"[A-Za-z_]", safe):
            safe = "m_" + safe
        rel = f"src/modules/{safe}/module.cpp"
        path = rebuild / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            f"// Generated by {TOOL} {VERSION}. PLACEHOLDER ONLY - not recovered original source.\n"
            f"#include <cstddef>\n\n"
            f"namespace reweave::modules::{safe} {{\n"
            f"  // TODO(reconstruction): implement behavior only from independent design/license.\n"
            f"  std::size_t {safe}_size() {{ return 0; }}\n"
            f"}}\n",
            encoding="utf-8",
        )
        cpp_files.append(rel)

    smoke = "#include <cassert>\n#include <cstddef>\n\n"
    for i, m in enumerate(modules[:100]):
        safe = re.sub(r"[^A-Za-z0-9_]", "_", m.get("name", "module"))[:60] or f"module_{i}"
        if not re.match(r"[A-Za-z_]", safe):
            safe = "m_" + safe
        smoke += f"namespace reweave::modules::{safe} {{ std::size_t {safe}_size(); }}\n"
    smoke += "\nint main() {\n"
    for i, m in enumerate(modules[:100]):
        safe = re.sub(r"[^A-Za-z0-9_]", "_", m.get("name", "module"))[:60] or f"module_{i}"
        if not re.match(r"[A-Za-z_]", safe):
            safe = "m_" + safe
        smoke += f"  assert(reweave::modules::{safe}::{safe}_size() == 0);\n"
    smoke += "  return 0;\n}\n"
    (rebuild / "src" / "smoke.cpp").write_text(smoke, encoding="utf-8")

    cmake = [
        "cmake_minimum_required(VERSION 3.16)",
        "project(reweave_reconstruction LANGUAGES CXX)",
        "set(CMAKE_CXX_STANDARD 17)",
        "set(CMAKE_CXX_STANDARD_REQUIRED ON)",
        "",
    ]
    if cpp_files:
        cmake.append("add_library(reweave_modules STATIC")
        for rel in cpp_files:
            cmake.append(f"  {rel}")
        cmake.append(")")
    cmake += [
        "",
        "add_executable(reweave_smoke src/smoke.cpp)",
    ]
    if cpp_files:
        cmake.append("target_link_libraries(reweave_smoke PRIVATE reweave_modules)")
    cmake.append("")
    (rebuild / "CMakeLists.txt").write_text("\n".join(cmake), encoding="utf-8")
    build_sh = rebuild / "build.sh"
    build_sh.write_text(
        "#!/data/user/0/com.hm.ide/files/usr/bin/bash\n"
        "set -eu\n"
        "cd \"$(dirname \"$0\")\"\n"
        "mkdir -p build\n"
        "export LD_LIBRARY_PATH=\"$HOME/usr/lib:/data/user/0/com.hm.ide/files/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}\"\n"
        "CXX=\"${CXX:-clang++}\"\n"
        "$CXX -std=c++17 src/smoke.cpp $(find src/modules -name '*.cpp' | sort) -I src -o build/reweave_smoke\n"
        "./build/reweave_smoke\n",
        encoding="utf-8",
    )
    build_sh.chmod(0o755)

    (rebuild / "README.md").write_text(
        f"# {TOOL} reconstruction scaffold\n\n"
        "Generated placeholder scaffold. It contains no recovered original source code and no claimed implementation. "
        "Use it as a work plan, not as a drop-in replacement for the original game or engine.\n\n"
        "## Build\n\n```sh\ncmake -S . -B build && cmake --build build\n```\n\n"
        "Or use the direct toolchain script (works without CMake):\n\n```sh\n./build.sh\n```\n\n"
        "## What is here\n\n"
        "- `ARCHITECTURE.md` - the reconstruction blueprint summary.\n"
        "- `src/modules/...` - one placeholder translation unit per mapped module.\n"
        "- `src/smoke.cpp` - checks that every stub is present and callable.\n"
        "- `UNVERIFIED.md` - explicit unknowns and limits.\n",
        encoding="utf-8",
    )
    (rebuild / "ARCHITECTURE.md").write_text(
        f"# Reconstruction architecture\n\n"
        f"Target: `{result.get('target', {}).get('path', '')}`\n\n"
        f"Engine: **{result.get('engine', {}).get('primary', 'Unknown')}** "
        f"({result.get('engine', {}).get('confidence', 'low')} confidence)\n\n"
        f"Modules: {result.get('blueprint', {}).get('module_count', 0)}\n\n"
        "This is a structural map. It is not original source and does not recover game logic, assets, or server behavior.\n",
        encoding="utf-8",
    )
    (rebuild / "UNVERIFIED.md").write_text(
        "# Unverified / not recovered\n\n"
        + "\n".join(f"- {x}" for x in result.get("blueprint", {}).get("unknowns", []))
        + "\n"
        + "\n".join(f"- {x}" for x in result.get("limitations", []))
        + "\n",
        encoding="utf-8",
    )


def write_outputs(out: Path, result: dict[str, Any]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    result["tool"] = {"name": TOOL, "version": VERSION, "generated_at": utc_now()}
    (out / "report.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "report.md").write_text(render_markdown(result), encoding="utf-8")
    (out / "RECOVERY.md").write_text(render_recovery_md(result), encoding="utf-8")
    (out / "architecture.mmd").write_text(render_mermaid(result), encoding="utf-8")
    write_scaffold(out, result)


def verify_out(out: Path, deep: bool = False) -> int:
    errors: list[str] = []
    warnings: list[str] = []
    required = [
        "report.json",
        "report.md",
        "RECOVERY.md",
        "architecture.mmd",
        "rebuild/README.md",
        "rebuild/CMakeLists.txt",
        "rebuild/build.sh",
        "rebuild/UNVERIFIED.md",
    ]
    for rel in required:
        p = out / rel
        if not p.is_file():
            errors.append(f"missing: {rel}")
        elif p.stat().st_size == 0:
            errors.append(f"empty: {rel}")

    report_path = out / "report.json"
    report: dict[str, Any] = {}
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"report.json is not valid JSON: {exc}")

    if report:
        for key in ("tool", "target", "engine", "counts", "blueprint", "reconstruction"):
            if key not in report:
                errors.append(f"report.json missing key: {key}")
        counts = report.get("counts", {})
        if counts.get("native_libs") != len(report.get("native_libs", [])):
            errors.append("counts.native_libs does not match native_libs list")
        if counts.get("dex_files") != report.get("dex", {}).get("file_count", 0):
            errors.append("counts.dex_files does not match dex.file_count")
        if counts.get("managed_assemblies") != len(report.get("managed_assemblies", [])):
            errors.append("counts.managed_assemblies does not match managed_assemblies list")
        if counts.get("assets") != report.get("assets", {}).get("file_count"):
            errors.append("counts.assets does not match assets.file_count")
        modules = report.get("blueprint", {}).get("modules", [])
        if report.get("blueprint", {}).get("module_count") != len(modules):
            errors.append("blueprint.module_count does not match modules list")
        source = report.get("reconstruction", {}).get("source_recovery", {})
        if source.get("original_source") is not False:
            errors.append("reconstruction.source_recovery.original_source must be false")

        # Scaffold smoke references every module; check at least one and the build files.
        smoke = out / "rebuild" / "src" / "smoke.cpp"
        if smoke.is_file():
            smoke_text = smoke.read_text(encoding="utf-8", errors="replace")
            for m in modules[:20]:
                safe = re.sub(r"[^A-Za-z0-9_]", "_", m.get("name", "module"))[:60] or "module"
                if not re.match(r"[A-Za-z_]", safe):
                    safe = "m_" + safe
                if f"reweave::modules::{safe}::" not in smoke_text:
                    errors.append(f"smoke.cpp missing stub reference for module {m.get('name')}")
                    break
        if deep and report.get("target", {}).get("sha256"):
            t = Path(report["target"]["path"])
            if t.is_file():
                actual = sha256_file(t)
                if actual != report["target"]["sha256"]:
                    errors.append("target sha256 changed since scan (use --deep to check)")
            elif t.is_dir():
                warnings.append("target is a directory; hash not checked")
            else:
                warnings.append("target no longer exists; hash not checked")

    if warnings:
        for w in warnings:
            print(f"warning: {w}")
    if errors:
        for e in errors:
            print(f"error: {e}")
        print(f"verify: FAILED ({len(errors)} error(s))")
        return 1
    print(f"verify: OK ({len(required)} required files, report.json valid, counts consistent)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="reweave", description="Engine reconstruction workbench for APKs/source trees.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="scan an APK or source tree")
    scan.add_argument("target", type=Path)
    scan.add_argument("-o", "--out", type=Path, default=Path("reweave-out"))
    scan.add_argument("--max-native-libs", type=int, default=DEFAULT_MAX_NATIVE_LIBS)
    scan.add_argument("--max-dex-files", type=int, default=DEFAULT_MAX_DEX_FILES)
    scan.add_argument("--max-managed", type=int, default=DEFAULT_MAX_MANAGED)
    scan.add_argument("--max-native-functions", type=int, default=DEFAULT_MAX_NATIVE_FUNCTIONS)
    scan.add_argument("--recover", action="store_true", help="run JADX DEX decompilation and Rizin native disassembly under out/recovered")
    scan.add_argument("--deep", action="store_true", help="keep this flag reserved for future deeper analysis")
    scan.add_argument("--no-color", action="store_true", help="accepted for compatibility")

    verify = sub.add_parser("verify", help="verify a previous reweave output")
    verify.add_argument("out", type=Path)
    verify.add_argument("--deep", action="store_true", help="re-check target hash when available")

    sub.add_parser("version", help="print version")

    args = parser.parse_args(argv)
    if args.cmd == "version":
        print(f"{TOOL} {VERSION}")
        return 0

    rizin = find_rizin()
    aapt2 = shutil.which("aapt2")
    try:
        if args.cmd == "scan":
            result = analyze_target(
                args.target,
                rizin,
                aapt2,
                max_native_libs=args.max_native_libs,
                max_dex_files=args.max_dex_files,
                max_managed=args.max_managed,
                max_native_functions=args.max_native_functions,
                deep=args.deep,
                recover=args.recover,
                recovery_dir=args.out / "recovered",
            )
            write_outputs(args.out, result)
            print(f"Engine: {result['engine']['primary']} ({result['engine']['confidence']})")
            print(f"Native libs: {result['counts']['native_libs']}; DEX files: {result['counts']['dex_files']}; classes: {result['counts']['classes']}")
            if result.get("recovery", {}).get("requested"):
                print(f"Recovery: RECOVERY.md ({result['recovery']['dex'].get('java_files', 0)} Java files; {result['recovery']['native'].get('functions_recovered', 0)} disassembled functions)")
            print(f"Report: {args.out / 'report.md'}")
            print(f"JSON:   {args.out / 'report.json'}")
            print(f"Recovery: {args.out / 'RECOVERY.md'}")
            print(f"Scaffold: {args.out / 'rebuild'}")
            return 0
        if args.cmd == "verify":
            return verify_out(args.out, deep=args.deep)
    except Exception as exc:
        eprint(f"reweave: error: {exc}")
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
