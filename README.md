# dllshim

[![CI](https://github.com/lunizura/dllshim/actions/workflows/ci.yml/badge.svg)](https://github.com/lunizura/dllshim/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-HTML5%20Inspector-38bdf8)](https://lunizura.github.io/dllshim/)

**Zero-dependency x64 PE32+ Export Directory analyzer, `NONAME`/`DATA`/forwarder/alias-safe proxy DLL & CMake compiler, zero-MASM Win64 C++20 live JSONL API tracer, 3-Gate Fidelity Oracle, and dark-mode HTML5 inspector.**

**[Launch Live Interactive HTML5 Demo ->](https://lunizura.github.io/dllshim/)**

<p align="center">
  <a href="https://lunizura.github.io/dllshim/">
    <img src="docs/preview.png" alt="dllshim Interactive HTML5 Inspector" width="100%">
  </a>
</p>

- **100% Python stdlib runtime** (`dependencies = []`, Python `>=3.10`) — no `pefile`, `lief`, or `capstone`.
- **Zero-MASM Win64 C++20 interception** — clean `extern "C"` wrappers aliased via `.def` export mappings, supporting arbitrary C++ mangled symbols (`?CreateEngine@sim@@YAPEAXH@Z`) and ordinal-only `NONAME` exports.
- **OS-Loader-Safe Routing** — `.data`/`.rdata` `DATA` exports and chained forwarders (`NTDLL.RtlAllocHeap`) remain strictly OS-loader forwarded with `DATA` preservation, never wrapped in function thunks.
- **Alias-Safe** — several names bound to one ordinal/RVA (renamed APIs kept for compatibility) are preserved end-to-end: each alias gets its own `.def` line, forwards to its own upstream name, and shares the traced wrapper; a trace filter matching any alias traces the ordinal.
- **Hostile-DLL Safe** — export/DLL/section/forwarder strings from an untrusted binary are terminal-sanitized in CLI/HTML output (no ANSI/OSC escape injection), symbol names are validated against a strict `.def`-safe charset (MSVC template manglings with `$` included), and malformed export directories (size overflow past `SizeOfImage`, names pointing at null EAT slots, oversized strings) are rejected loudly instead of silently dropped.
- **Loader-Lock & Loop Safe** — lazy `LoadLibraryW` resolution outside `DllMain`, `\\\\.\\GLOBALROOT\\SystemRoot\\System32\\...` system DLL loop escape, and `thread_local` recursion protection in the JSONL tracer.

---

## Architecture

```text
PE32+/PE32 DLL ──▶ pe_exports.py (EAT + OrdinalBase + NONAME + DATA + Forwarders)
                        │
                        ▼
                   ShimSpec (models.py)
                        │
          ┌─────────────┼─────────────┐
          ▼             ▼             ▼
    codegen_cpp.py  oracle.py   report_html.py
    - <stem>.def    - Gate 1:   - Dark-mode HTML5
    - proxy_main    - Gate 2:     Export Routing Matrix
    - proxy_shim    - Gate 3:   - API Trace Preview
    - CMakeLists                  & Code Tabs
```

## Forwarding vs. Live Win64 API Tracing

| Export Class | `mode = "forward"` | `mode = "trace"` (x64) | `.def` Binding |
| :--- | :--- | :--- | :--- |
| `CODE` (named / C++ mangled) | OS loader forward (`mod.Sym`) | C++20 `__shim_wrap_<ord>` + JSONL trace | `Sym = __shim_wrap_<ord> @ord` |
| `CODE` (`NONAME` ordinal-only) | OS loader forward (`mod.#ord`) | C++20 `__shim_wrap_<ord>` + JSONL trace | `__noname_traced_<ord> = __shim_wrap_<ord> @ord NONAME` |
| `DATA` (`.data` / `.rdata`) | OS loader forward + `DATA` | OS loader forward + `DATA` (never wrapped!) | `Sym = mod.Sym @ord DATA` |
| `FORWARDED` (chained) | Preserved verbatim (`NTDLL.RtlAllocHeap`) | Preserved verbatim | `Sym = NTDLL.RtlAllocHeap @ord` |
| Alias names (same ordinal) | One `.def` line per name, each forwarding to its own upstream name | All aliases share the ordinal's wrapper | `Alias = __shim_wrap_<ord> @ord` |

### Building with MSVC (`lib.exe` + `cl.exe`) or CMake

When compiling a `.def` file containing external DLL forwarders with MSVC, run `lib.exe /DEF` to generate an `.exp` file first (which avoids `link.exe` `LNK2001` checks on forwarded external symbols):

```cmd
lib /nologo /DEF:engine_api.def /MACHINE:X64 /OUT:engine_api_exp.lib
cl /nologo /std:c++latest /O2 /EHsc /W4 /WX /LD proxy_main.cpp engine_api_exp.exp /Fe:engine_api.dll
```

The generated `CMakeLists.txt` automates this two-step for MSVC and uses `<stem>.def` directly for MinGW `g++`.

---

## Installation

Requires Python 3.10+.

```bash
pip install git+https://github.com/lunizura/dllshim.git
# Or install from a local clone:
pip install -e .
```

## CLI Quickstart

```bash
# 1. Inspect a DLL's Export Address Table
dllshim exports examples/samples/engine_api.dll
dllshim exports examples/samples/engine_api.dll --json

# 2. Generate an editable ShimSpec JSON
dllshim init-spec examples/samples/version_mock.dll --mode trace -o version_spec.json

# 3. Verify 3-Gate Export Fidelity & Loader-Loop Safety
dllshim verify version_spec.json

# 4. Generate C++20 proxy source, .def, and CMakeLists.txt
dllshim generate examples/samples/engine_api.dll --mode trace -o out/engine_shim

# 5. Render standalone dark-mode HTML5 Export Routing Inspector
dllshim inspect examples/samples/engine_api.dll -o engine_inspector.html
```

Set `DLLSHIM_TRACE_PATH` at runtime to redirect JSONL trace output:

```powershell
$env:DLLSHIM_TRACE_PATH = "C:\temp\api_trace.jsonl"
```

---

## Part of the Binary, Reverse Engineering & 3D Toolkit

| Tool | Focus | Live Demo |
| :--- | :--- | :---: |
| [`glbdiff`](https://github.com/lunizura/glbdiff) | Semantic diff, CI budget gate & 3D HTML5 inspector for glTF/GLB assets | [Live Demo](https://lunizura.github.io/glbdiff/) |
| [`patchradar`](https://github.com/lunizura/patchradar) | PE32+/ELF64 semantic binary patch differ, 1-day CVE triage & SARIF gate | [Live Demo](https://lunizura.github.io/patchradar/) |
| [`wirespec`](https://github.com/lunizura/wirespec) | PCAP/PCAPNG protocol RE -> Wireshark Lua, Kaitai `.ksy` & C++20 dissectors | [Live Demo](https://lunizura.github.io/wirespec/) |
| [`codecforge`](https://github.com/lunizura/codecforge) | Infer unknown binary formats -> round-trip-verified Python/C++20/Kaitai codecs | [Live Demo](https://lunizura.github.io/codecforge/) |
| **`dllshim`** | NONAME/DATA-safe x64 Windows proxy DLLs & Win64 C++20 live JSONL API tracers | [Live Demo](https://lunizura.github.io/dllshim/) |
| [`structforge`](https://github.com/lunizura/structforge) | PE64/ELF64 RTTI & VTable harvester, heap-dump struct recovery & C++20 SDKs | [Live Demo](https://lunizura.github.io/structforge/) |
| [`sigforge`](https://github.com/lunizura/sigforge) | Compiler-resilient x86-64 AOB signature synthesis & AVX2 C++20 scanners | [Live Demo](https://lunizura.github.io/sigforge/) |
