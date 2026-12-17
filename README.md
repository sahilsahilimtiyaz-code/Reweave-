# Reweave

**Reweave** is an engine-reconstruction workbench for Android games and source trees. It looks inside an APK or a source tree, fingerprints the engine/format, inventories what is recoverable, and writes a reconstruction blueprint plus a clearly labelled placeholder scaffold.

It is inspired by the REA / Rizin part of the reverse-engineering ecosystem, but it is specialized: instead of only showing disassembly and strings, it tries to answer “what engine is this, what modules/asset/script surfaces exist, and what would a rebuild plan look like?” — while separating observed evidence from guesses.

> **Status:** working prototype 0.2.0. It does **not** recover original source code and is **not** a playable clone. Reconstructing a full AAA game engine (netcode, anti-cheat, editorial content, assets, tooling) is a much larger research/engineering effort. `--recover` adds real JADX decompilation for DEX/Java and Rizin disassembly for native functions, but those outputs are decompiled code/disassembly, not original source.

## Quick start

On this Android sandbox:

```sh
cd /data/user/0/com.hm.ide/files/reweave
./reweave scan build/fixture.apk -o build/reweave-fixture-out
./reweave verify build/reweave-fixture-out --deep
```

Add `--recover` to generate available source/disassembly outputs:

```sh
./reweave scan build/fixture.apk -o build/reweave-fixture-recover --recover
```

The `./reweave` wrapper finds `$HOME/runtime/bin/python3`. If you run it elsewhere, use a Python 3.11+ interpreter:

```sh
python3 reweave.py scan TARGET -o OUTPUT_DIR
python3 reweave.py scan TARGET -o OUTPUT_DIR --recover
python3 reweave.py verify OUTPUT_DIR --deep
python3 reweave.py version
```

Example on your own APK/source tree:

```sh
./reweave scan /path/to/app.apk -o out --max-native-libs 8 --max-dex-files 8
./reweave scan /path/to/source/tree -o out
./reweave scan /path/to/app.apk -o out-recovered --recover --max-native-functions 40
```

Outputs:

- `out/report.md` — human-readable report
- `out/report.json` — machine-readable evidence/counts
- `out/RECOVERY.md` — recovery mode status and exact limits (`--recover` only)
- `out/recovered/java` — JADX decompiled Java/Kotlin, when `--recover` and DEX are present
- `out/recovered/native` — Rizin function disassembly, when `--recover` and native libs are present
- `out/recovered/managed` — ILSpy C#, when available and `--recover`
- `out/architecture.mmd` — Mermaid diagram
- `out/rebuild/` — placeholder scaffold (`README.md`, `ARCHITECTURE.md`, `CMakeLists.txt`, `build.sh`, `src/modules/...`, `src/smoke.cpp`, `UNVERIFIED.md`)

Run `./reweave verify out --deep` after any scan. It checks required files, JSON validity, count consistency, and (with `--deep`) the target hash when available.

## What it does

- **APK/extracted APK/source intake**
  - ZIP/APK entries, manifest, native libs, DEX, managed DLLs, asset paths and sizes.
  - For a source tree: build files, file/language inventory, engine markers, and any `.so`/`.dex`/`.dll` present.
- **Engine fingerprinting**
  - Unity/IL2CPP/Mono markers (`libunity.so`, `libil2cpp.so`, `global-metadata.dat`, `Assembly-CSharp.dll`).
  - Unreal markers (`libUnreal.so`, `.uasset`, `.umap`).
  - Cocos/Godot markers, with a Custom/Unknown fallback.
  - Confidence is based on how many independent markers are present.
- **Native libraries (Rizin 0.9.1, bundled)**
  - ELF/arch/bits/stripped/static/PIE info, sections, imports, exports, symbols/functions, strings.
  - Engine/version hints and coarse theme counts (audio, physics, networking, UI, analytics/ads, save/metadata).
  - Does not execute the library or reconstruct function semantics.
- **DEX parsing (stdlib)**
  - Reads DEX headers/string/type/class/method/field tables without requiring JADX.
  - Counts classes/methods/fields and lists top packages/class samples.
- **Managed assemblies**
  - PE/CLR header and metadata stream presence check. Deep table decoding is not implemented yet.
- **Recovery mode (`--recover`)**
  - DEX → JADX decompiled Java/Kotlin under `out/recovered/java` (real decompilation; not original source).
  - Native functions → Rizin function analysis + disassembly under `out/recovered/native` (structure/disassembly; not C++ source).
  - Managed .NET → ILSpy/ilspycmd C# when installed, otherwise an explicit not-run/limitation.
  - Unity IL2CPP/Unreal markers are detected/inventoried; engine-specific IL2CPP/Unreal reconstruction remains a separate tool/integration.
- **Manifest**
  - Uses `aapt2 dump xmltree` when available (package/minSdk/targetSdk/application label), with a plain-XML fallback.
  - Resource-reference labels (e.g. `@0x7f...`) are shown as references, not guessed.
- **Blueprint + scaffold**
  - Derives module names from native libs, managed assemblies, Unity data paths, and DEX packages.
  - Writes a CMake project and a direct `build.sh` with placeholder stubs and a smoke test.
  - The scaffold is explicitly **not** recovered source; it is a work plan that compiles and runs.

## Reconstruction maturity / what “95%” would mean

“95% engine reconstruction” is not one measurable number, so the report reports slices instead:

| Area | What this tool can produce | Current limit |
|---|---|---|
| Engine identification | Engine family/version hints and confidence from markers/symbols/strings | May be wrong if stripped/packed/obfuscated |
| Structure inventory | Modules, native libs, DEX classes/methods, assets/build files | Asset contents/format semantics not deeply parsed |
| Native function structure | Rizin function inventory/disassembly | Not original C++ source; optimized/inlined logic may be incomplete |
| Source recovery | JADX-decompiled Java/Kotlin from DEX when available | Not original source; native C++ source is not recovered |
| Behavior | Nothing yet | Static-only; no runtime tracing, netcode, anti-cheat, or server logic |
| Rebuild | Blueprint + placeholder scaffold | Not a working clone or recovered implementation |

A 95% whole-engine claim would require all of those slices, including assets/server behavior and original-equivalent logic. That is not claimed here; it is a separate, target-specific research/engineering effort.

## IW9 / Warzone Mobile: what the research says

- Public engine references list **Call of Duty: Warzone Mobile** as using **IW 9.0** (the evolution of IW 8.0), and describe IW 9.0 as the first engine iteration shared across multiple CoD studios. IW is descended from id Tech 3 / Quake III-era code, with proprietary Infinity Ward additions.
- A public 2026 experiment rebuilt **Call of Duty: Modern Warfare 2 (2009, IW4)** with AI agents: reports claim **99% of functions present** and **83% matching the original binary byte-for-byte**, after roughly 500B+ tokens and a large agent swarm. A separate project, **iw4L**, is a from-scratch Rust/Bevy runtime for MW2, not original source recovery.
- Those numbers are real but extremely target-specific: a 2009 PC executable, massive human/AI iteration, and a narrow byte/function metric. They are not evidence that a generic APK-to-engine tool can hit 60–95%, and they say nothing about Warzone Mobile’s mobile build, server logic, anti-cheat, or assets.
- Reweave now recognizes IW markers such as `.iwd` files and `iw3`–`iw9` version hints, and can inventory them. It does **not** yet parse IW fastfiles (`.ff`), IW asset bundles, or reconstruct IW9 behavior/source.

## Percentages: what 60/70/80/95% would have to mean

| Claim | Minimal interpretation | Reweave status |
|---|---|---|
| 60% | Some modules/functions/assets inventoried | Partial inventory is possible; no behavior/source |
| 70% | More native function structure + some decompiled Java | Partial disassembly/DEX only; no native/IL2CPP source |
| 80% | Large structural coverage with reconstructed modules | Still no behavior, assets semantics, or working clone |
| 95% | Near-complete source/behavior replacement | Not claimed; would need original/source-equivalent logic, assets, server, and manual work |

A percentage without a definition is just a slogan. Reweave reports slices and evidence instead of a fake whole-engine score.

## What it is not

- Not a full decompiler. It can decompile DEX/Java with JADX and disassemble native functions with Rizin, but it does not turn native code back into original C/C++ or recover original C# source.
- Not a game clone, asset packer, or server/netcode emulator.
- Not a dynamic analyzer. It is static-only unless you add tooling later.
- Not guaranteed on obfuscated/packed/encrypted/anti-cheat-protected binaries; those may show low confidence or unknowns.
- Not legal advice and not a license to use proprietary code.

## Tested here

- **Synthetic APK fixture** (`fixtures/make_fixture.py`): Unity-high detection, 2 native libraries analyzed with Rizin, manifest parsed, scaffold builds/runs with `clang++`, `verify --deep` passes. 12 unit/integration tests pass.
- **Real open-source APK**: `org.fdroid.fdroid` 2.0.3 (`build/fdroid.apk`, 13 MB, F-Droid, used only as a generic Android test). Full scan with 2 native/2 DEX limits found **22,439 DEX classes / 130,239 methods / 56,128 fields**, parsed the manifest (`org.fdroid.fdroid`, minSdk 24, targetSdk 37), and verified. This is not a game and is not used for any game claim.
- **Recovery on the same real APK**: `--recover` produced **5,731 JADX Java/Kotlin files (~75 MiB)** from one DEX and **20 Rizin disassembly entries**, and `verify --deep` passed. This proves the recovery path works on real DEX, while still labeling it decompiled code, not original source.
- **Negative checks**: tampering with counts makes `verify` fail; missing `report.md`/`RECOVERY.md` fails; source-tree scans work; a tampered/missing file is detected.

Known sandbox note: CMake’s compiler probe fails in this particular Android environment, so scaffold verification uses direct `clang++` (and `build.sh`). The generated CMake project is standard; on a normal desktop toolchain it should configure/build normally.

## Dependencies / what was downloaded

- **Python 3.14** (tested; 3.11+ should work). No pip dependencies; the core uses the standard library.
- **Rizin 0.9.1** official Android-aarch64 build, extracted under `tools/data/data/org.rizinorg.rizininstaller/bin/rizin` in this workspace. `tools/` is not included in the default source release: redistributing the binary requires Rizin's license/notice and a rights review. Install Rizin separately for that path.
- **JDK 21, JADX 1.5.7, APKTool 3.0.3, aapt2 16.0.0.4** installed via Termux `pkg` in this sandbox. Core reweave does not require JADX/APKTool; `aapt2` is used for binary manifests when present, and JADX is used by `--recover` when available.
- **CMake/Ninja/Make/Clang 21** installed in the sandbox for scaffold build checks. `build.sh` uses `clang++` directly and does not require CMake.

See `RESEARCH.md` for the research notes and source links, and `THIRD_PARTY.md` for bundled/tool licensing notes before redistribution.

## Using it on a Warzone Mobile APK or source tree

**Legal/ethical boundary first:** Warzone Mobile is proprietary Activision software. An APK and especially “source code” may be copyrighted, licensed, confidential, or restricted. Only analyze files you own or have explicit permission to analyze. Do not circumvent DRM/anti-cheat or distribute recovered code/assets. Do not use this to build a cheat or a commercial clone. Interoperability/reverse-engineering exceptions (e.g. DMCA §1201(f)) are narrow and jurisdiction-specific; get legal advice if this matters commercially.

If you have the rights:

```sh
# APK
./reweave scan /path/to/base.apk -o warzone-out --max-native-libs 8 --max-dex-files 8

# With recovery outputs (JADX/Rizin; decompiled/disassembly, not original source)
./reweave scan /path/to/base.apk -o warzone-out-recovered --recover \
  --max-native-libs 8 --max-dex-files 8 --max-native-functions 40

# or a source/extracted tree
./reweave scan /path/to/source_or_extracted_apk -o warzone-out
./reweave scan /path/to/source_or_extracted_apk -o warzone-out-recovered --recover

./reweave verify warzone-out --deep
./reweave verify warzone-out-recovered --deep
```

Then read:

1. `warzone-out/report.md` — engine fingerprint, inventory, native/DEX findings, what was not recovered.
2. `warzone-out/report.json` — exact counts and evidence.
3. `warzone-out-recovered/RECOVERY.md` — what JADX/Rizin actually produced and the limits.
4. `warzone-out/architecture.mmd` — structural map.
5. `warzone-out/rebuild/UNVERIFIED.md` — explicit unknowns/limits.

If it is a split APK/App Bundle, extract the base/split APKs first (for example with `bundletool`); reweave currently expects a single APK or a directory/tree. If the payload is packed/encrypted, expect lower confidence and more unknowns.

Public claims about the engine used by Call of Duty: Mobile / Warzone Mobile are inconsistent (some sources say Unity for CoD Mobile, others say Warzone Mobile uses the PC/IW engine). Treat engine name/version as something to verify from the actual artifacts, not as an assumption. reweave is designed to report what it observes.

## Roadmap / next engineering steps

1. Deep Unity IL2CPP metadata parsing (`global-metadata.dat`, script maps) and asset-bundle extraction.
2. Unreal `.uasset`/`.umap`/COOK parsing and asset inventory.
3. Stronger native analysis: function call graphs, data-flow summaries, and a pluggable pseudocode provider (Ghidra/IDA/Rizin plugins) behind a stable interface.
4. DEX recovery filters/selection (package/class limits, incremental updates) around the working JADX path.
5. Split APK/App Bundle support (`bundletool`).
6. Dynamic/runtime analysis (only with consent and where legal) for behavior confirmation.
7. Confidence scoring and version-to-version diffs.
8. A proper plugin/provider architecture so new engines/formats can be added without changing the CLI.

Current recovery scope: DEX→JADX Java/Kotlin and native→Rizin disassembly. IL2CPP/Unreal engine-specific recovery is detected/inventoried but not yet reconstructed.

## Project layout

```
reweave.py                 CLI and analysis pipeline
reweave                    wrapper script
fixtures/make_fixture.py   synthetic APK generator
tests/test_reweave.py      integration/negative tests
tools/                     optional vendored Rizin build (not committed; license review required)
build/                     local test fixtures/outputs (ignored; not required for use)
RESEARCH.md                research notes and sources
```

`RECOVERY.md` and `recovered/` are generated inside each scan output; they are not committed source. The default source release excludes `build/` and `tools/`; add `tools/` only after including Rizin's license/notice and confirming redistribution rights.

## License

reweave’s own code is MIT (see `LICENSE`). Any game, APK, source, or asset you analyze remains the property of its owner; this tool gives you no rights to it.
