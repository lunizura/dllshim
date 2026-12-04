from __future__ import annotations

import re
from dataclasses import dataclass, field

from dllshim.codegen_cpp import (
    _def_stem,
    generate_shim_project,
    is_symbol_traced,
    normalize_forward_module,
)
from dllshim.errors import DllShimError
from dllshim.models import (
    MAX_PE_ORDINAL,
    ExportKind,
    ShimSpec,
    extract_pe_basename,
    validate_shim_spec,
)
from dllshim.pe_exports import parse_pe_exports
from dllshim.synthetic_pe import SyntheticExport, build_synthetic_dll


@dataclass(frozen=True)
class GateResult:
    name: str
    passed: bool
    details: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class OracleResult:
    passed: bool
    score: float
    gate1: GateResult
    gate2: GateResult
    gate3: GateResult
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


_DEF_LINE_RE = re.compile(
    r"^\s*(?P<lhs>\S+)\s*=\s*(?P<rhs>\S+)\s+@(?P<ord>\d+)(?P<tail>(?:\s+(?:NONAME|DATA))*)\s*$"
)
_DLLMAIN_SIG_RE = re.compile(r"\bDllMain\s*\([^)]*\)\s*\{")
_LOADLIBRARY_CALL_RE = re.compile(
    r"\b(?:LoadLibrary(?:Ex)?[AW]?|load_upstream_dll|resolve_export)\s*\("
)
_RAW_STR_START_RE = re.compile(r'(?:u8|u|U|L)?R"([^\s()\\]{0,16})\(')


def _strip_cpp_comments_and_literals(cpp_text: str) -> str:
    """Strip C/C++ comments and string/character literal contents while preserving line breaks."""
    out: list[str] = []
    i = 0
    n = len(cpp_text)
    while i < n:
        ch = cpp_text[i]

        # Line comment // ...
        if ch == "/" and i + 1 < n and cpp_text[i + 1] == "/":
            i += 2
            while i < n and cpp_text[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and cpp_text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (cpp_text[i] == "*" and cpp_text[i + 1] == "/"):
                if cpp_text[i] == "\n":
                    out.append("\n")
                i += 1
            i = min(i + 2, n)
            out.append(" ")
            continue

        # C++ raw string literal: R"delim(...)delim" (with optional L/u/U/u8 prefix)
        if ch in ("R", "L", "u", "U"):
            raw_m = _RAW_STR_START_RE.match(cpp_text, i)
            if raw_m is not None:
                delim = raw_m.group(1)
                close_seq = f'){delim}"'
                close_idx = cpp_text.find(close_seq, raw_m.end())
                out.append('""')
                if close_idx == -1:
                    break
                i = close_idx + len(close_seq)
                continue

        # Normal string literal "..."
        if ch == '"':
            out.append('""')
            i += 1
            while i < n:
                if cpp_text[i] == "\\":
                    i += 2
                    continue
                if cpp_text[i] == '"':
                    i += 1
                    break
                i += 1
            continue

        # Character literal '...'
        if ch == "'":
            out.append("''")
            i += 1
            while i < n:
                if cpp_text[i] == "\\":
                    i += 2
                    continue
                if cpp_text[i] == "'":
                    i += 1
                    break
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _extract_dllmain_bodies(cpp_text: str) -> list[str | None]:
    stripped = _strip_cpp_comments_and_literals(cpp_text)
    bodies: list[str | None] = []
    for m in _DLLMAIN_SIG_RE.finditer(stripped):
        brace_start = m.end() - 1
        depth = 0
        body: str | None = None
        for idx in range(brace_start, len(stripped)):
            ch = stripped[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    body = stripped[brace_start + 1 : idx]
                    break
        bodies.append(body)
    return bodies


def _extract_dllmain_body(cpp_text: str) -> str | None:
    bodies = _extract_dllmain_bodies(cpp_text)
    return bodies[0] if bodies else None


def _is_self_forwarding_loop(dll_name: str, upstream_target: str) -> bool:
    upstream = upstream_target.strip()
    if not upstream:
        return True
    dll_norm = extract_pe_basename(dll_name).lower().rstrip(".")
    if not dll_norm:
        return True

    norm = upstream.replace("/", "\\")
    norm_lower = norm.lower()

    # GLOBALROOT breaks the loader loop cleanly
    if norm_lower.startswith(("\\\\.\\globalroot\\", "\\\\?\\globalroot\\")):
        return False

    # Handle Windows drive prefixes: "C:\dir\foo.dll" is explicit, "C:foo.dll" is drive-relative
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        rest = norm[2:]
        if rest.startswith("\\"):
            return False
        norm = rest

    if norm.startswith("\\"):
        return False

    if "\\" in norm:
        parent, leaf = norm.rsplit("\\", 1)
        if not all(seg in (".", "") for seg in parent.split("\\")):
            return False
        candidate = leaf.lower().rstrip(".")
    else:
        candidate = norm.lower().rstrip(".")

    if not candidate:
        return True
    if candidate == dll_norm:
        return True
    if f"{candidate}.dll" == dll_norm:
        return True
    if candidate == f"{dll_norm}.dll":
        return True
    return False


def _check_gate1_bijection(spec: ShimSpec, files: dict[str, str]) -> GateResult:
    details: list[str] = []
    try:
        validate_shim_spec(spec)
        fwd_mod = normalize_forward_module(spec.config.upstream_target)
    except DllShimError as exc:
        details.append(f"Spec validation error: {exc}")
        return GateResult(name="Gate 1: Export Coverage & Bijection", passed=False, details=details)

    expected_def = f"{_def_stem(spec.dll_name)}.def"
    def_candidates = [name for name in files if name.lower().endswith(".def")]
    if not def_candidates:
        details.append("Missing generated .def file")
        return GateResult(name="Gate 1: Export Coverage & Bijection", passed=False, details=details)
    if expected_def not in files:
        details.append(f"Missing expected .def file {expected_def!r}")
        def_name = def_candidates[0]
    else:
        def_name = expected_def

    def_text = files[def_name]
    lines = def_text.splitlines()
    try:
        exports_idx = next(i for i, ln in enumerate(lines) if ln.strip().upper() == "EXPORTS")
    except StopIteration:
        details.append(f"{def_name} missing EXPORTS header")
        return GateResult(name="Gate 1: Export Coverage & Bijection", passed=False, details=details)

    expected_library = f'LIBRARY "{spec.dll_name}"'
    saw_library = False
    for raw_hdr in lines[:exports_idx]:
        stripped_hdr = raw_hdr.strip()
        if not stripped_hdr or stripped_hdr.startswith(";"):
            continue
        if stripped_hdr == expected_library and not saw_library:
            saw_library = True
        else:
            details.append(f"Unexpected directive before EXPORTS in {def_name}: {stripped_hdr!r}")
    if not saw_library:
        details.append(f"{def_name} missing expected header {expected_library!r}")

    # Entries are keyed by (ordinal, LHS name): alias exports legitimately
    # repeat an ordinal with different names, so ordinal alone is not a key.
    parsed_entries: dict[tuple[int, str], tuple[str, set[str]]] = {}
    for raw_line in lines[exports_idx + 1 :]:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        m = _DEF_LINE_RE.match(raw_line)
        if not m:
            details.append(f"Unparseable .def export line: {stripped!r}")
            continue
        ord_num = int(m.group("ord"))
        if ord_num < 1 or ord_num > MAX_PE_ORDINAL:
            details.append(f"Ordinal @{ord_num} out of 16-bit PE bounds (1..{MAX_PE_ORDINAL})")
        flags = set(m.group("tail").split())
        entry_key = (ord_num, m.group("lhs"))
        if entry_key in parsed_entries:
            details.append(
                f"Duplicate .def entry {m.group('lhs')!r} @{ord_num} in {def_name}"
            )
        parsed_entries[entry_key] = (m.group("rhs"), flags)

    expected_by_ord = {sym.ordinal: sym for sym in spec.exports}
    # (ordinal, export_name) per expected .def line; export_name is None for
    # the single NONAME line of an ordinal-only export.
    expected_entries: list[tuple[int, str | None]] = []
    for sym in spec.exports:
        if sym.name is None:
            expected_entries.append((sym.ordinal, None))
        else:
            expected_entries.extend((sym.ordinal, name) for name in sym.all_names)

    noname_by_ord: dict[int, tuple[str, str, set[str]]] = {
        parsed_ord: (lhs, rhs, flags)
        for (parsed_ord, lhs), (rhs, flags) in parsed_entries.items()
        if lhs.startswith("__noname_")
    }

    def _find_parsed(ord_num: int, export_name: str | None) -> tuple[str, str, set[str]] | None:
        if export_name is not None:
            hit = parsed_entries.get((ord_num, export_name))
            return (export_name, hit[0], hit[1]) if hit is not None else None
        return noname_by_ord.get(ord_num)

    matched_keys: set[tuple[int, str]] = set()
    for ord_num, export_name in expected_entries:
        sym = expected_by_ord[ord_num]
        found = _find_parsed(ord_num, export_name)
        if found is None:
            label = export_name if export_name is not None else "<NONAME>"
            details.append(f"Missing .def entry for {label!r} @{ord_num}")
            continue
        lhs, rhs, flags = found
        matched_keys.add((ord_num, lhs))
        has_noname = "NONAME" in flags
        has_data = "DATA" in flags

        if export_name is None:
            if not has_noname:
                details.append(f"Ordinal @{ord_num} is NONAME in spec but lacks NONAME in .def")
        elif has_noname:
            details.append(f"Named export {export_name!r} (@{ord_num}) must not have NONAME")

        if sym.kind == ExportKind.DATA and not has_data:
            details.append(f"DATA export @{ord_num} missing DATA keyword in .def")
        if sym.kind != ExportKind.DATA and has_data:
            details.append(f"Non-DATA export @{ord_num} illegally marked DATA in .def")

        traced = is_symbol_traced(spec, sym)
        expected_wrapper = f"__shim_wrap_{ord_num}"
        if sym.kind == ExportKind.FORWARDED:
            if rhs != sym.forward_target:
                details.append(
                    f"Forwarded export @{ord_num} RHS mismatch: expected "
                    f"{sym.forward_target!r}, got {rhs!r}"
                )
        elif traced:
            if rhs != expected_wrapper:
                details.append(
                    f"Traced export @{ord_num} expected RHS {expected_wrapper!r}, got {rhs!r}"
                )
        else:
            expected_rhs = (
                f"{fwd_mod}.{export_name}" if export_name is not None else f"{fwd_mod}.#{ord_num}"
            )
            if rhs == expected_wrapper:
                details.append(f"Untraced export @{ord_num} illegally routed to {expected_wrapper}")
            elif rhs != expected_rhs:
                details.append(
                    f"Forwarded/{sym.kind.value} export @{ord_num} RHS mismatch: expected "
                    f"{expected_rhs!r}, got {rhs!r}"
                )

    for ord_num, lhs in sorted(set(parsed_entries.keys()) - matched_keys):
        details.append(f"Unexpected extra .def entry {lhs!r} @{ord_num}")

    cpp_text = files.get("proxy_main.cpp", "")
    if not cpp_text.strip():
        details.append("Missing or empty proxy_main.cpp for wrapper verification")
    else:
        for ord_num, sym in expected_by_ord.items():
            wrapper_sig = f"__shim_wrap_{ord_num}("
            if is_symbol_traced(spec, sym):
                if wrapper_sig not in cpp_text:
                    details.append(
                        f"Traced export @{ord_num} missing wrapper definition {wrapper_sig} "
                        f"in proxy_main.cpp"
                    )
            else:
                if wrapper_sig in cpp_text:
                    details.append(
                        f"Untraced/{sym.kind.value} export @{ord_num} has forbidden wrapper "
                        f"{wrapper_sig} in proxy_main.cpp"
                    )

    passed = len(details) == 0
    if passed:
        details.append(
            f"Verified 1:1 bijection for {len(spec.exports)} export(s) "
            f"({len(expected_entries)} .def entries incl. aliases)"
        )
    return GateResult(name="Gate 1: Export Coverage & Bijection", passed=passed, details=details)


def _check_gate2_safety(spec: ShimSpec, files: dict[str, str]) -> GateResult:
    details: list[str] = []

    if _is_self_forwarding_loop(spec.dll_name, spec.config.upstream_target):
        details.append(
            f"Self-forwarding loader loop detected: dll_name={spec.dll_name!r} -> "
            f"upstream_target={spec.config.upstream_target!r}"
        )

    for sym in spec.exports:
        if sym.trace_enabled and sym.kind != ExportKind.CODE:
            details.append(
                f"Unsafe trace_enabled=True on {sym.kind.value} export "
                f"{sym.name or f'#{sym.ordinal}'}"
            )
        if sym.kind == ExportKind.FORWARDED and sym.forward_target:
            # The loader splits Module.Symbol at the first dot, while a
            # module spelled with its extension (foo.dll.Bar) splits at the
            # last; check both readings for a self-forwarding loop.
            fwd_candidates = {sym.forward_target}
            if "." in sym.forward_target:
                fwd_candidates.add(sym.forward_target.split(".", 1)[0])
                fwd_candidates.add(sym.forward_target.rsplit(".", 1)[0])
            if any(_is_self_forwarding_loop(spec.dll_name, cand) for cand in fwd_candidates):
                details.append(
                    f"Self-forwarding loader loop in FORWARDED export "
                    f"{sym.name or f'#{sym.ordinal}'}: dll_name={spec.dll_name!r} -> "
                    f"forward_target={sym.forward_target!r}"
                )

    expected_def = f"{_def_stem(spec.dll_name)}.def"
    required_files = ("proxy_shim.hpp", "proxy_main.cpp", expected_def, "CMakeLists.txt")
    for req in required_files:
        content = files.get(req, "")
        if not isinstance(content, str) or not content.strip():
            details.append(f"Missing or empty required generated file: {req}")

    cpp_text = files.get("proxy_main.cpp", "")
    if cpp_text.strip():
        dllmain_bodies = _extract_dllmain_bodies(cpp_text)
        if not dllmain_bodies:
            details.append("proxy_main.cpp missing DllMain entrypoint")
        else:
            for body in dllmain_bodies:
                if body is None:
                    details.append("proxy_main.cpp has malformed/unterminated DllMain block")
                elif _LOADLIBRARY_CALL_RE.search(body):
                    details.append("Loader-lock violation: LoadLibrary called inside DllMain")

    hpp_text = files.get("proxy_shim.hpp", "")
    if hpp_text.strip() and "in_trace" not in hpp_text:
        details.append("proxy_shim.hpp missing recursion guard (in_trace) in log_api_call")

    passed = len(details) == 0
    if passed:
        details.append("No loader loops, no DllMain LoadLibrary calls, DATA/FORWARDED protected")
    return GateResult(
        name="Gate 2: Loader-Loop & Loader-Lock Safety", passed=passed, details=details
    )


def _run_gate3_stress_matrix() -> tuple[GateResult, float]:
    details: list[str] = []
    score = 0.0

    stress_dll = build_synthetic_dll(
        dll_name="stress_probe.dll",
        ordinal_base=10,
        exports=[
            SyntheticExport(
                ordinal=10,
                name="StandardCExport",
                kind=ExportKind.CODE,
                aliases=("StandardCExportAlias",),
            ),
            SyntheticExport(
                ordinal=11,
                name="?CreateEngine@sim@@YAPEAXH@Z",
                kind=ExportKind.CODE,
            ),
            SyntheticExport(ordinal=13, name=None, kind=ExportKind.CODE),
            SyntheticExport(
                ordinal=14,
                name="g_EngineState",
                kind=ExportKind.DATA,
                data_value=0x1337,
            ),
            SyntheticExport(
                ordinal=15,
                name="SleepForward",
                kind=ExportKind.FORWARDED,
                forward_target="KERNEL32.Sleep",
            ),
        ],
    )

    try:
        parsed = parse_pe_exports(stress_dll)
        parsed.config.mode = "trace"
        files = generate_shim_project(parsed)
        def_text = files["stress_probe.def"]
    except DllShimError as exc:
        return (
            GateResult(
                name="Gate 3: Synthetic Edge-Case Stress Matrix",
                passed=False,
                details=[f"Stress matrix generation failed: {exc}"],
            ),
            0.0,
        )

    by_ord = {sym.ordinal: sym for sym in parsed.exports}

    # 1. Standard C export + alias name bound to the same ordinal/wrapper
    if (
        10 in by_ord
        and by_ord[10].kind == ExportKind.CODE
        and by_ord[10].aliases == ["StandardCExportAlias"]
        and "StandardCExport = __shim_wrap_10 @10" in def_text
        and "StandardCExportAlias = __shim_wrap_10 @10" in def_text
    ):
        score += 20.0
    else:
        details.append("Edge class 1 (Standard C export + alias) failed")

    # 2. C++ mangled export
    if (
        11 in by_ord
        and by_ord[11].name == "?CreateEngine@sim@@YAPEAXH@Z"
        and "?CreateEngine@sim@@YAPEAXH@Z = __shim_wrap_11 @11" in def_text
    ):
        score += 20.0
    else:
        details.append("Edge class 2 (C++ mangled export) failed")

    # 3. Sparse ordinal gap (12 skipped) + NONAME + OrdinalBase > 1
    if (
        parsed.ordinal_base == 10
        and 12 not in by_ord
        and 13 in by_ord
        and by_ord[13].name is None
        and "__noname_traced_13 = __shim_wrap_13 @13 NONAME" in def_text
    ):
        score += 20.0
    else:
        details.append("Edge class 3 (Sparse NONAME + OrdinalBase>1) failed")

    # 4. .data DATA export never wrapped in C++
    if (
        14 in by_ord
        and by_ord[14].kind == ExportKind.DATA
        and "g_EngineState = stress_probe_orig.g_EngineState @14 DATA" in def_text
        and "__shim_wrap_14" not in files["proxy_main.cpp"]
    ):
        score += 20.0
    else:
        details.append("Edge class 4 (.data DATA protection) failed")

    # 5. Chained forwarder preserved verbatim
    if (
        15 in by_ord
        and by_ord[15].kind == ExportKind.FORWARDED
        and "SleepForward = KERNEL32.Sleep @15" in def_text
        and "__shim_wrap_15" not in files["proxy_main.cpp"]
    ):
        score += 20.0
    else:
        details.append("Edge class 5 (Chained KERNEL32.Sleep forwarder) failed")

    passed = score >= 90.0
    if passed:
        details.append(f"All 5 PE export edge classes passed ({score:.1f}/100.0)")
    return (
        GateResult(
            name="Gate 3: Synthetic Edge-Case Stress Matrix", passed=passed, details=details
        ),
        score,
    )


def verify_shim_spec(spec: ShimSpec, generated_files: dict[str, str] | None = None) -> OracleResult:
    """Run the 3-Gate Export-Table Fidelity & Loop-Safety Oracle."""
    warnings: list[str] = []
    files = generated_files
    if files is None:
        try:
            files = generate_shim_project(spec)
        except DllShimError as exc:
            files = {}
            warnings.append(f"Codegen skipped due to validation failure: {exc}")

    gate1 = _check_gate1_bijection(spec, files)
    gate2 = _check_gate2_safety(spec, files)
    gate3, score = _run_gate3_stress_matrix()

    errors: list[str] = []
    if not gate1.passed:
        errors.extend(gate1.details)
    if not gate2.passed:
        errors.extend(gate2.details)
    if not gate3.passed:
        errors.extend(gate3.details)

    if spec.arch == "x86" and spec.config.mode == "trace":
        warnings.append(
            "x86 tracing disabled in Win64 wrapper generator; exports routed via OS forward"
        )

    overall_passed = gate1.passed and gate2.passed and gate3.passed and score >= 90.0
    return OracleResult(
        passed=overall_passed,
        score=score,
        gate1=gate1,
        gate2=gate2,
        gate3=gate3,
        errors=errors,
        warnings=warnings,
    )
