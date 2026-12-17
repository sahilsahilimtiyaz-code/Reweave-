# reweave research notes

Date: 2026-12-17

## 1. What the comparison tools do

### REA (Reverse Engineer Anything)
REA is an open-source MCP server + CLI for coding agents. Its README describes a 42-tool workbench across native binaries, .NET, Android, firmware, JavaScript/Electron, and browser targets. It can open binaries, list strings/symbols/procedures, trace xrefs/callers/callees, decompile/pseudocode, and produce call graphs. It is designed to return observations, limitations, and unknowns rather than a single confident answer. It can use external engines/providers (for example Hopper, Ghidra, IDA, or Rizin/objdump/GDB) and does not claim to recover original source or automatically clone an application.

Key takeaway for reweave: “show evidence + limitations” is the right contract. A tool that says “engine reconstructed” without confidence levels and unknowns is not trustworthy.

### Rizin
Rizin is a portable reverse-engineering framework/CLI: binary opening, disassembly, analysis, scripting, debugging, and forensic use. It is the kind of engine reweave can use for native libraries. Rizin’s Unix-friendly CLI and JSON commands (`ij`, `iSj`, `iij`, `iEj`, `isj`, `izj`) make it suitable for programmatic inventory.

reweave uses a bundled official Android-aarch64 Rizin 0.9.1 build because the Distro package in this sandbox had a library/soname mismatch.

## 2. What is inside an Android game APK?

The exact contents depend on the engine and build pipeline, but common patterns are:

- `AndroidManifest.xml` — package, SDK levels, components/permissions (binary XML; `aapt2` can dump it).
- `lib/<abi>/*.so` — native engine/code. Unity often has `libunity.so` and/or `libil2cpp.so`; Unreal often has `libUnreal.so` and engine/runtime libraries; other engines have their own names.
- `assets/bin/Data/Managed/Assembly-CSharp.dll` and `Metadata/global-metadata.dat` — Unity Mono/IL2CPP script/metadata markers.
- `assets/bin/Data/level0`, `resources.assets`, other asset bundles — game content/objects.
- `classes.dex` / `classes2.dex` — Android/Java/Kotlin code, sometimes a thin shell around the engine.
- `assets/` streaming content, plugins, and engine-specific data.

Real games may pack/encrypt assets, split across APKs/App Bundles, or use custom loaders. reweave handles plain single-APK ZIP structure and extracted trees; it does not yet unpack encrypted/packed asset formats or App Bundles.

Unity-specific notes from public write-ups: IL2CPP builds convert C# to native code and ship `global-metadata.dat` plus `libil2cpp.so`; Mono builds can include managed DLLs. The metadata is not simply “source”; recovering class/method structure is possible, but original C# source and logic are not directly present.

Unreal/other engines may store cooked assets in `.uasset`/`.umap`/pak files and use native runtime libraries; asset formats are complex and often version-specific. A generic extension inventory is useful; deep parsing needs a format/ue-version-specific plugin.

## 3. Engine reconstruction: what is realistic?

Reverse-engineering a game engine can mean several different things:

1. **Identification** — engine family/version, ABIs, build pipeline, module names.
2. **Structural reconstruction** — modules, classes/functions, imports/exports, asset/script inventories, architecture map.
3. **Behavioral reconstruction** — understanding specific features/logic, ideally with dynamic analysis and lots of manual work.
4. **Source recovery** — recovering original source text or a close equivalent. This is the hardest and often impossible for optimized/stripped/obfuscated code.
5. **Rebuild/clone** — implementing a working replacement, including assets, content, netcode, tooling, and compatibility. This is a product/engineering effort, not a one-command output.

Public research on source-code recovery from binaries (e.g. “Practical Source Code Recovery from Binary Functions Using Large Language Models”, arXiv 2607.09452, 2026) shows promising LLM-assisted pipelines for individual functions, not full-engine recovery. Decompilation is not original source; optimization, stripping, inline functions, and engine runtime make whole-engine reconstruction extremely hard.

reweave’s target is #1 + #2 plus a scaffold for #3/#5, with explicit uncertainty. It does not claim #4 or a playable clone.

### What `--recover` actually produces

- **DEX/Java/Kotlin:** JADX decompilation to `recovered/java` (real decompiler output; still not original source).
- **Native:** Rizin function analysis plus disassembly under `recovered/native` (structure/instruction-level; not C++ source).
- **Managed .NET:** ILSpy/ilspycmd C# when installed; otherwise an explicit `not-run`/limitation.
- **Unity IL2CPP / Unreal:** markers/assets are detected and inventoried; engine-specific C#/Blueprint/C++ reconstruction is not implemented yet.

That is a real first pass, not a full source-recovery product. The report distinguishes `java_files`, `functions_recovered`, and limitations so the output cannot silently imply original code.

## 4. Warzone Mobile / Call of Duty: Mobile reality check

Public claims are inconsistent. Some community/historical sources say Call of Duty: Mobile has used Unity; others say Warzone Mobile uses the same engine family as the PC release (often described as an IW/Unreal-related engine). This is exactly the kind of claim that should be verified from the actual APK/source, not assumed.

Also: “I have the source code” needs provenance. Commercial game source is normally not public; if it was obtained improperly, analyzing/distributing it can create legal risk even if the tool itself is generic. reweave can inspect a file you are allowed to inspect, but it cannot establish ownership or legality.

The practical path is:

1. Confirm you have rights/permission.
2. Run reweave on the APK or source tree.
3. Use the report’s engine markers and unknowns to decide whether deeper engine-specific work is justified.
4. Use engine-specific tools/parsers only with the right licenses and legal clearance.

## 5. Legal/security notes

- Copyright applies to code, assets, and likely binary structure/arrangement in some jurisdictions; reverse engineering for interoperability can have exceptions (e.g. DMCA §1201(f) in the US, EU similar rules), but they are narrow and not a general license.
- EULAs/license terms may prohibit reverse engineering, extraction, or distribution regardless of copyright exceptions.
- Anti-circumvention rules may apply to DRM/packing/encryption; bypassing them can be separate infringement.
- Do not distribute recovered code, assets, or a derivative clone without clearance. Do not use the output for cheating, piracy, or unauthorized monetization.
- This is not legal advice; consult a lawyer for commercial use.

## 6. What reweave does differently

- **Engine-first**: fingerprints engine/format before dumping everything.
- **Evidence labels**: reports observed counts, sample strings/symbols, and explicit unknowns.
- **Blueprint, not fake source**: generates module stubs and a build smoke test, clearly marked placeholders.
- **Verification**: `reweave verify` checks report structure, count consistency, scaffold files, `RECOVERY.md`, and optionally the target hash; tampering is detected.
- **APK-aware**: manifest via aapt2, DEX parsing, native libs, asset inventory, split/source support.
- **Recovery outputs**: JADX DEX decompilation and Rizin native disassembly are generated under `recovered/` and summarized with exact counts; they are labeled decompiled/disassembly, not original source.
- **Honest limits**: packed/encrypted/anti-cheat targets may be unknown; no dynamic analysis or server logic.

## 7. Sources / further reading

- REA README/npm: `https://github.com/morluto/rea`, `https://www.npmjs.com/package/rea-agents`
- Rizin: `https://github.com/rizinorg/rizin`, `https://book.rizin.re/`
- JADX: `https://github.com/skylot/jadx`
- Ghidra: `https://github.com/NationalSecurityAgency/ghidra`
- Il2CppDumper / Cpp2IL: `https://github.com/Perfare/Il2CppDumper`, `https://github.com/Perfare/Cpp2IL`
- ILSpy: `https://github.com/icsauce/ILSpy` or `https://github.com/mono/ILSpy`
- iw4L (MW2/IW4 Rust runtime): `https://github.com/vladtrc/iw4L`
- Public MW2 AI-decompilation reports (99% functions present / 83% byte-exact): Tom’s Hardware, 2026-10-12; see also the linked iw4L/reimplementation write-ups.
- radare2 Unity support: `https://github.com/radareorg/r2unity`
- Unity IL2CPP/APK reversing write-ups (e.g. Almost Secure, “Reverse engineering a Unity-based Android game”; secskills Unity IL2CPP skill)
- “Practical Source Code Recovery from Binary Functions Using Large Language Models,” arXiv 2607.09452 (2026)
- EFF Coders’ Rights / reverse-engineering FAQ and DMCA interoperability discussions
- F-Droid API/APK used for a real generic Android test: `https://f-droid.org/api/v1/packages/org.fdroid.fdroid`

## 9. IW9 / Warzone Mobile and the 2009 MW2 experiment

Public references list **Call of Duty: Warzone Mobile** as using **IW 9.0**, an evolution of IW 8.0 and the first engine iteration shared across multiple CoD studios. IW descends from id Tech 3 / Quake III-era code with proprietary Infinity Ward additions.

A separate 2026 public experiment rebuilt **Call of Duty: Modern Warfare 2 (2009, IW4)** with AI agents; reports claim **99% of functions present** and **83% byte-exact** after roughly 500B+ tokens and a large agent swarm. **iw4L** is a from-scratch Rust/Bevy runtime for MW2, not original source recovery. Those results are narrow, target-specific, and required enormous human/AI iteration. They are not a generic APK-to-engine 95% result and do not describe Warzone Mobile’s mobile build, server, anti-cheat, or assets.

Reweave now recognizes `.iwd`/IW version markers and can inventory them, but it does not parse IW fastfiles (`.ff`), IW asset bundles, or reconstruct IW9 behavior/source.

## 10. Percentage policy

Do not treat 60/70/80/95% as a single engine score. A percentage needs a denominator: functions present, functions byte-identical, source files recovered, behavior coverage, asset coverage, or buildability. Reweave reports slices (engine confidence, module/asset counts, disassembly count, Java file count, limitations) and explicitly marks `original_source: false`.

## 11. Bottom line

A tool named reweave can realistically provide a strong, honest first pass: identify engine/format, inventory native/script/asset surfaces, decompile DEX with JADX, disassemble native functions with Rizin, and produce a rebuild blueprint/scaffold with evidence and verification. It cannot honestly promise full AAA engine reconstruction or original source recovery in one pass, and it must be used only with appropriate rights. That limitation is part of the product, not a bug.
