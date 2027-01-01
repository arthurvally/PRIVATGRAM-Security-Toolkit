# Desktop App Inspector

Inspect a locally obtained, user-selected executable or library without launching it. The separate CLI preserves the existing `python -m inspector` Android workflow. Use Python 3.11 or newer; the desktop parser has no additional dependencies.

```sh
python -m inspector.desktop_cli path/to/application.exe --output-dir desktop-report
```

On Windows, for example, supply an explicit executable path (quoted if it contains spaces). On Linux supply an ELF executable or shared object, and on macOS the Mach-O executable inside the application bundle. The tool does not automatically enumerate installed programs, extract installers, follow symlinks or load libraries.

The output directory must be new. Reports record SHA-256 of the exact inspected snapshot, size, format and limited evidence with file offsets. The scanner does not intentionally connect to a network or execute the target. Arbitrary paths, strings, credentials and unknown library names from binary metadata are not included. The report is local unless the user shares it; a digest can still identify a known file.

## Coverage and interpretation

| Format | Evidence |
| --- | --- |
| Windows PE32/PE32+ | Normal import table DLL names and selected exact imported API identifiers; counts, ordinal imports, certificate table declaration, mitigation flags as declarations |
| Linux ELF32/64 | File-backed program headers and `DT_NEEDED` library names, both byte orders; no dynamic symbol disassembly |
| macOS Mach-O | Thin and bounded universal images, selected dylib load commands, signature command declaration; per-slice metadata |

For example, `BCryptGenRandom` is a crypto API reference, `WinHttpOpen` is a network API reference, and `sentry.dll` is a telemetry-related library-name indicator. None proves execution, data collection, a tracker, malicious intent, or an insecure application. `liboqs` names do not establish active post-quantum protection. The catalog is deliberately narrow; it is neither a malware signature database nor a complete tracker list. An empty result is not a safety verdict.

Certificate/signature declarations are unverified; this is not Authenticode, notarization, package signing, publisher identity, revocation or reputation validation. Delay imports, dynamically resolved libraries, arbitrary embedded strings, custom/obfuscated/static-linked code, network destinations, actual data collection and runtime behavior are not assessed. PE bound import symbol tables may be partial. Unrecognized or malformed formats fail without a report. It is not a full loader or executable validator.

Limits: 64 MiB input, 16 MiB selected tables, 256 library declarations per image, 8192 PE import entries, 512-byte names, 4096 Mach-O/dynamic entries, 8 universal slices. No extraction, decompression or scanning of directories/packages. Reports contain allowlisted identifiers only; known Unix library base names can match numeric version suffixes. Full publisher validation and behavior observations are future work.

## Tests

```sh
python -m unittest discover -s tests -p test_desktop_inspector.py -v
python tools/run_desktop_smoke.py
```

Synthetic fixtures cover ordinary and malformed file structures, known and lookalike identifiers, limits and escaped/no-clobber reports. CI also inspects the known host Python binary and its native SSL extension without executing those targets for inspection. Their digests, JSON/HTML, format and limitations are verified independently per OS. A synthetic fixture is not a real application or proof of any behavior.

Format references: [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), [ELF gABI dynamic linking](https://gabi.xinuos.com/elf/09-dynamic.html), [Apple Mach-O loader definitions](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h).
