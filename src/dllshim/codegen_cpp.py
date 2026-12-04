from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

from dllshim.errors import ShimValidationError
from dllshim.models import (
    ExportKind,
    ExportSymbol,
    ShimSpec,
    extract_pe_basename,
    normalize_upstream_module,
    validate_shim_spec,
)

_SAFE_CMAKE_FILENAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*$")


@dataclass(frozen=True)
class GeneratedProject:
    files: dict[str, str]


def normalize_forward_module(upstream_target: str) -> str:
    """Normalize an upstream DLL target into a PE export forwarder module specifier."""
    return normalize_upstream_module(upstream_target)


def is_symbol_traced(spec: ShimSpec, sym: ExportSymbol) -> bool:
    """Return True iff sym should be routed through a C++20 Win64 trace wrapper."""
    if spec.arch != "x64":
        return False
    if spec.config.mode != "trace":
        return False
    if sym.kind != ExportKind.CODE:
        return False
    if sym.trace_enabled:
        return True
    filters = spec.config.trace_filter
    if not filters:
        return True
    ord_token = f"#{sym.ordinal}"
    # A filter matching any alias traces the whole ordinal: aliases share
    # one wrapper, so routing must be decided per-ordinal, not per-name.
    return any(
        any(fnmatch.fnmatchcase(name, pat) for name in sym.all_names)
        or fnmatch.fnmatchcase(ord_token, pat)
        for pat in filters
    )


def _escape_cpp_str(value: str) -> str:
    """Escape a Python string safely for C++ narrow/wide string literals without hex greediness."""
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\a":
            out.append("\\a")
        elif ch == "\v":
            out.append("\\v")
        elif code < 0x20 or code == 0x7F:
            # 3-digit octal escapes always terminate after 3 digits in C++ (no hex greediness).
            out.append(f"\\{code:03o}")
        else:
            out.append(ch)
    return "".join(out)


def _def_stem(dll_name: str) -> str:
    base = extract_pe_basename(dll_name)
    if not base:
        return "proxy"
    stem = base[:-4] if base.lower().endswith(".dll") else Path(base).stem
    return stem if stem else "proxy"


def _build_def_file(spec: ShimSpec) -> str:
    fwd_mod = normalize_forward_module(spec.config.upstream_target)
    lines: list[str] = [
        f'LIBRARY "{spec.dll_name}"',
        "EXPORTS",
    ]
    for sym in sorted(spec.exports, key=lambda s: s.ordinal):
        data_flag = " DATA" if sym.kind == ExportKind.DATA else ""
        if sym.kind == ExportKind.FORWARDED:
            assert sym.forward_target is not None
            if sym.name is not None:
                for export_name in sym.all_names:
                    lines.append(f"    {export_name} = {sym.forward_target} @{sym.ordinal}")
            else:
                lines.append(
                    f"    __noname_fwd_{sym.ordinal} = {sym.forward_target} @{sym.ordinal} NONAME"
                )
        elif not is_symbol_traced(spec, sym):
            if sym.name is not None:
                # Each alias forwards to its own upstream name: the original
                # DLL exports every alias, and importers bind by name.
                for export_name in sym.all_names:
                    lines.append(
                        f"    {export_name} = {fwd_mod}.{export_name} "
                        f"@{sym.ordinal}{data_flag}"
                    )
            else:
                lines.append(
                    f"    __noname_pass_{sym.ordinal} = {fwd_mod}.#{sym.ordinal} "
                    f"@{sym.ordinal} NONAME{data_flag}"
                )
        else:
            if sym.name is not None:
                for export_name in sym.all_names:
                    lines.append(
                        f"    {export_name} = __shim_wrap_{sym.ordinal} @{sym.ordinal}"
                    )
            else:
                lines.append(
                    f"    __noname_traced_{sym.ordinal} = __shim_wrap_{sym.ordinal} "
                    f"@{sym.ordinal} NONAME"
                )
    return "\n".join(lines) + "\n"


def _build_proxy_shim_hpp(spec: ShimSpec) -> str:
    upstream_esc = _escape_cpp_str(spec.config.upstream_target)
    trace_path_esc = _escape_cpp_str(spec.config.trace_log_path or "dllshim_trace.jsonl")
    return f"""#pragma once

#ifndef DLLSHIM_GEN_RUNTIME_HELPERS
#define DLLSHIM_GEN_RUNTIME_HELPERS

#include <atomic>
#include <cstdint>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>

namespace dllshim_rt {{

inline constexpr wchar_t kUpstreamDllPath[] = L"{upstream_esc}";
inline constexpr char kDefaultTracePath[] = "{trace_path_esc}";

inline std::mutex& trace_mutex() noexcept {{
    static std::mutex mtx;
    return mtx;
}}

inline std::atomic<std::uint64_t>& trace_seq() noexcept {{
    static std::atomic<std::uint64_t> seq{{0}};
    return seq;
}}

inline HMODULE load_upstream_dll() noexcept {{
    static std::once_flag once;
    static HMODULE mod = nullptr;
    std::call_once(once, []() {{
        mod = ::LoadLibraryW(kUpstreamDllPath);
    }});
    return mod;
}}

inline void* resolve_export(const char* name, std::uint16_t ordinal) noexcept {{
    HMODULE mod = load_upstream_dll();
    if (!mod) {{
        return nullptr;
    }}
    LPCSTR proc = name
        ? name
        : reinterpret_cast<LPCSTR>(static_cast<std::uintptr_t>(ordinal));
    return reinterpret_cast<void*>(::GetProcAddress(mod, proc));
}}

inline void append_json_escaped(std::string& out, const char* s) {{
    if (!s) {{
        return;
    }}
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(s); *p != 0; ++p) {{
        const unsigned char c = *p;
        if (c == '\\\\') {{
            out += "\\\\\\\\";
        }} else if (c == '"') {{
            out += "\\\\\\"";
        }} else if (c == '\\n') {{
            out += "\\\\n";
        }} else if (c == '\\r') {{
            out += "\\\\r";
        }} else if (c == '\\t') {{
            out += "\\\\t";
        }} else if (c < 0x20) {{
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\\\u%04x", static_cast<unsigned int>(c));
            out += buf;
        }} else {{
            out.push_back(static_cast<char>(c));
        }}
    }}
}}

inline void log_api_call(
    const char* exp_name,
    std::uint32_t ord,
    std::uint64_t rcx,
    std::uint64_t rdx,
    std::uint64_t r8,
    std::uint64_t r9,
    std::uint64_t ret_rax) noexcept {{
    thread_local bool in_trace = false;
    if (in_trace) {{
        return;
    }}
    struct RecursionGuard {{
        bool& active;
        DWORD saved_error;
        explicit RecursionGuard(bool& flag) noexcept
            : active(flag), saved_error(::GetLastError()) {{
            active = true;
        }}
        ~RecursionGuard() noexcept {{
            active = false;
            ::SetLastError(saved_error);
        }}
    }} guard(in_trace);

    try {{
        char env_path[1024]{{}};
        const DWORD env_len = ::GetEnvironmentVariableA(
            "DLLSHIM_TRACE_PATH", env_path, static_cast<DWORD>(sizeof(env_path)));
        const char* log_path =
            (env_len > 0 && env_len < sizeof(env_path)) ? env_path : kDefaultTracePath;

        const std::uint64_t seq = trace_seq().fetch_add(1, std::memory_order_relaxed) + 1;
        const DWORD tid = ::GetCurrentThreadId();

        std::string line;
        line.reserve(256);
        char prefix[128];
        std::snprintf(
            prefix,
            sizeof(prefix),
            "{{\\"seq\\":%llu,\\"tid\\":%lu,\\"ordinal\\":%u,\\"func\\":\\"",
            static_cast<unsigned long long>(seq),
            static_cast<unsigned long>(tid),
            static_cast<unsigned int>(ord));
        line += prefix;
        append_json_escaped(line, exp_name ? exp_name : "");

        char regs[192];
        std::snprintf(
            regs,
            sizeof(regs),
            "\\",\\"rcx\\":\\"0x%llx\\",\\"rdx\\":\\"0x%llx\\","
            "\\"r8\\":\\"0x%llx\\",\\"r9\\":\\"0x%llx\\",\\"ret\\":\\"0x%llx\\"}}\\n",
            static_cast<unsigned long long>(rcx),
            static_cast<unsigned long long>(rdx),
            static_cast<unsigned long long>(r8),
            static_cast<unsigned long long>(r9),
            static_cast<unsigned long long>(ret_rax));
        line += regs;

        std::lock_guard<std::mutex> lock(trace_mutex());
        HANDLE hFile = ::CreateFileA(
            log_path,
            FILE_APPEND_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {{
            DWORD written = 0;
            ::WriteFile(hFile, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
            ::CloseHandle(hFile);
        }}
    }} catch (...) {{
    }}
}}

}}  // namespace dllshim_rt

#else

namespace dllshim_rt {{

inline void* resolve_export(const char* /*name*/, std::uint16_t /*ordinal*/) noexcept {{
    return nullptr;
}}

inline void log_api_call(
    const char* /*exp_name*/,
    std::uint32_t /*ord*/,
    std::uint64_t /*rcx*/,
    std::uint64_t /*rdx*/,
    std::uint64_t /*r8*/,
    std::uint64_t /*r9*/,
    std::uint64_t /*ret_rax*/) noexcept {{}}

}}  // namespace dllshim_rt

#endif  // _WIN32

#endif  // DLLSHIM_GEN_RUNTIME_HELPERS
"""


def _build_proxy_main_cpp(spec: ShimSpec) -> str:
    traced = [
        sym for sym in sorted(spec.exports, key=lambda s: s.ordinal) if is_symbol_traced(spec, sym)
    ]
    wrappers: list[str] = []
    for sym in traced:
        name_arg = f'"{_escape_cpp_str(sym.name)}"' if sym.name is not None else "nullptr"
        display_name = sym.name if sym.name is not None else f"#{sym.ordinal}"
        display_esc = _escape_cpp_str(display_name)
        wrappers.append(
            f"""extern "C" std::uint64_t __shim_wrap_{sym.ordinal}(
    std::uint64_t a0, std::uint64_t a1, std::uint64_t a2, std::uint64_t a3,
    std::uint64_t a4, std::uint64_t a5, std::uint64_t a6, std::uint64_t a7) {{
    using OrigFn = std::uint64_t (*)(
        std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t,
        std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t);
    static std::atomic<void*> cached{{nullptr}};
    void* fn = cached.load(std::memory_order_acquire);
    if (!fn) {{
        fn = ::dllshim_rt::resolve_export({name_arg}, {sym.ordinal}u);
        cached.store(fn, std::memory_order_release);
    }}
    const std::uint64_t ret =
        fn ? reinterpret_cast<OrigFn>(fn)(a0, a1, a2, a3, a4, a5, a6, a7) : 0ULL;
    ::dllshim_rt::log_api_call("{display_esc}", {sym.ordinal}u, a0, a1, a2, a3, ret);
    return ret;
}}"""
        )

    wrappers_block = "\n\n".join(wrappers)
    if wrappers_block:
        wrappers_block = f"\n{wrappers_block}\n"

    return f"""#include "proxy_shim.hpp"
{wrappers_block}
#ifdef _WIN32
BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID /*lpReserved*/) {{
    if (reason == DLL_PROCESS_ATTACH) {{
        ::DisableThreadLibraryCalls(hMod);
    }}
    return TRUE;
}}
#endif
"""


def _cmake_target_name(stem: str) -> str:
    sanitized = re.sub(r"[^A-Za-z0-9_]", "_", stem)
    if not sanitized or sanitized[0].isdigit():
        sanitized = f"shim_{sanitized}"
    return sanitized


def _build_cmake_lists(spec: ShimSpec, def_filename: str) -> str:
    stem = _def_stem(spec.dll_name)
    if (
        not _SAFE_CMAKE_FILENAME_RE.match(stem)
        or ".." in stem
        or not _SAFE_CMAKE_FILENAME_RE.match(def_filename)
        or ".." in def_filename
    ):
        raise ShimValidationError(
            f"Unsafe stem or .def filename for CMakeLists.txt: stem={stem!r}, def={def_filename!r}"
        )
    target = _cmake_target_name(stem)
    msvc_machine = "X64" if spec.arch == "x64" else "X86"
    return f"""cmake_minimum_required(VERSION 3.20)
project({target}_proxy LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    # Compile .def forwarders via lib.exe into .exp so link.exe does not reject
    # external DLL forwarder targets with LNK2001.
    set(DLLSHIM_EXP_FILE "${{CMAKE_CURRENT_BINARY_DIR}}/{target}_exports.exp")
    set(DLLSHIM_IMP_LIB "${{CMAKE_CURRENT_BINARY_DIR}}/{target}_exports.lib")
    add_custom_command(
        OUTPUT "${{DLLSHIM_EXP_FILE}}" "${{DLLSHIM_IMP_LIB}}"
        COMMAND lib.exe /nologo "/DEF:${{CMAKE_CURRENT_SOURCE_DIR}}/{def_filename}"
                /MACHINE:{msvc_machine} "/OUT:${{DLLSHIM_IMP_LIB}}"
        DEPENDS "${{CMAKE_CURRENT_SOURCE_DIR}}/{def_filename}"
        COMMENT "Compiling {def_filename} export forwarders into .exp"
        VERBATIM
    )
    set_source_files_properties("${{DLLSHIM_EXP_FILE}}" PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE)
    add_library({target} SHARED proxy_main.cpp "${{DLLSHIM_EXP_FILE}}")
    target_compile_options({target} PRIVATE /W4 /EHsc /utf-8)
else()
    add_library({target} SHARED proxy_main.cpp "{def_filename}")
    set_target_properties({target} PROPERTIES PREFIX "")
    target_compile_options({target} PRIVATE -Wall -Wextra)
endif()

set_target_properties({target} PROPERTIES OUTPUT_NAME "{stem}")
"""


def generate_shim_project(spec: ShimSpec) -> dict[str, str]:
    """Generate proxy_shim.hpp, proxy_main.cpp, <stem>.def, and CMakeLists.txt."""
    validate_shim_spec(spec)
    stem = _def_stem(spec.dll_name)
    def_filename = f"{stem}.def"
    return {
        "proxy_shim.hpp": _build_proxy_shim_hpp(spec),
        "proxy_main.cpp": _build_proxy_main_cpp(spec),
        def_filename: _build_def_file(spec),
        "CMakeLists.txt": _build_cmake_lists(spec, def_filename),
    }


def compile_shim_project(spec: ShimSpec) -> GeneratedProject:
    return GeneratedProject(files=generate_shim_project(spec))
