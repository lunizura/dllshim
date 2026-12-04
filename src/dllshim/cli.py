from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Literal

from dllshim import __version__
from dllshim.codegen_cpp import _def_stem, generate_shim_project
from dllshim.errors import DllShimError, ShimValidationError
from dllshim.models import ShimSpec, sanitize_display_text as _safe
from dllshim.oracle import verify_shim_spec
from dllshim.pe_exports import demangle_hint, parse_pe_exports_file
from dllshim.report_html import render_html_report


def _load_spec_or_dll(path_str: str) -> ShimSpec:
    p = Path(path_str)
    if p.suffix.lower() == ".json":
        try:
            raw_text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ShimValidationError(f"Invalid UTF-8 in ShimSpec JSON {p}: {exc}") from exc
        return ShimSpec.from_json(raw_text)
    return parse_pe_exports_file(p)


def _apply_overrides(
    spec: ShimSpec,
    *,
    mode: Literal["forward", "trace"] | None = None,
    upstream: str | None = None,
    trace_log: str | None = None,
    trace_filter: list[str] | None = None,
) -> ShimSpec:
    if mode is not None:
        spec.config.mode = mode
    if upstream is not None:
        spec.config.upstream_target = upstream
    if trace_log is not None:
        spec.config.trace_log_path = trace_log
    if trace_filter:
        spec.config.trace_filter = list(trace_filter)
    return spec


def _cmd_exports(args: argparse.Namespace) -> int:
    spec = parse_pe_exports_file(args.dll)
    if args.json:
        print(spec.to_json())
        return 0

    # Every string below comes from the untrusted binary: sanitize so a
    # crafted DLL cannot inject terminal escape sequences via `exports`.
    print(
        f"DLL: {_safe(spec.dll_name)} | Arch: {spec.arch} | OrdinalBase: {spec.ordinal_base} | "
        f"ImageBase: 0x{spec.image_base:X} | Exports: {len(spec.exports)}"
    )
    print(f"Default Upstream: {_safe(spec.config.upstream_target)}")
    for sym in spec.exports:
        name_display = _safe(sym.name) if sym.name is not None else "<NONAME>"
        if sym.aliases:
            name_display += " (aka " + ", ".join(_safe(a) for a in sym.aliases) + ")"
        hint = demangle_hint(sym.name)
        hint_suffix = f" ({_safe(hint)})" if hint else ""
        fwd_suffix = f" -> {_safe(sym.forward_target)}" if sym.forward_target else ""
        print(
            f"  @{sym.ordinal:<4d} [{sym.kind.value.upper():<9s}] "
            f"{_safe(sym.section_name or '-'):<8s} 0x{sym.rva:08X}  "
            f"{name_display}{hint_suffix}{fwd_suffix}"
        )
    return 0


def _cmd_init_spec(args: argparse.Namespace) -> int:
    spec = parse_pe_exports_file(args.dll)
    _apply_overrides(
        spec,
        mode=args.mode,
        upstream=args.upstream,
        trace_log=args.trace_log,
        trace_filter=args.filter,
    )
    payload = spec.to_json() + "\n"
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
        print(f"Wrote ShimSpec to {_safe(str(out_path))}")
    else:
        print(payload, end="")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    spec = _load_spec_or_dll(args.target)
    result = verify_shim_spec(spec)
    status = "PASS" if result.passed else "FAIL"
    print(f"Oracle {status} (score: {result.score:.1f}/100.0)")
    for gate in (result.gate1, result.gate2, result.gate3):
        g_status = "PASS" if gate.passed else "FAIL"
        print(f"  [{g_status}] {gate.name}")
        for line in gate.details:
            print(f"      - {_safe(line)}")
    for warn in result.warnings:
        print(f"  [WARN] {_safe(warn)}")
    return 0 if result.passed else 1


def _cmd_generate(args: argparse.Namespace) -> int:
    spec = _load_spec_or_dll(args.target)
    _apply_overrides(
        spec,
        mode=args.mode,
        upstream=args.upstream,
        trace_log=args.trace_log,
        trace_filter=args.filter,
    )
    files = generate_shim_project(spec)
    result = verify_shim_spec(spec, files)
    if not result.passed:
        for err in result.errors:
            print(f"error: {_safe(err)}", file=sys.stderr)
        return 1

    stem = _def_stem(spec.dll_name)
    out_dir = Path(args.output) if args.output else Path(f"{stem}_shim")
    out_dir.mkdir(parents=True, exist_ok=True)
    for filename, content in files.items():
        (out_dir / filename).write_text(content, encoding="utf-8")
    print(f"Generated {len(files)} proxy artifact(s) in {_safe(str(out_dir))}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    spec = _load_spec_or_dll(args.target)
    files = generate_shim_project(spec)
    result = verify_shim_spec(spec, files)
    html_text = render_html_report(spec, generated_files=files, oracle_result=result)
    stem = _def_stem(spec.dll_name)
    out_path = Path(args.output) if args.output else Path(f"{stem}_inspector.html")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_text, encoding="utf-8")
    print(f"Wrote HTML5 inspector report to {_safe(str(out_path))}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dllshim",
        description=(
            "Zero-dependency x64 PE32+ proxy DLL, NONAME/DATA/forwarder-safe shim, "
            "and live JSONL Win64 API tracer compiler."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_exports = sub.add_parser("exports", help="Inspect PE Export Address Table")
    p_exports.add_argument("dll", help="Path to target PE32+/PE32 DLL")
    p_exports.add_argument("--json", action="store_true", help="Emit ShimSpec JSON to stdout")
    p_exports.set_defaults(func=_cmd_exports)

    p_init = sub.add_parser("init-spec", help="Generate editable ShimSpec JSON from a DLL")
    p_init.add_argument("dll", help="Path to target PE32+/PE32 DLL")
    p_init.add_argument("--mode", choices=["forward", "trace"], default=None)
    p_init.add_argument("--upstream", default=None, help="Upstream DLL path or name")
    p_init.add_argument("--trace-log", default=None, help="Default JSONL trace output path")
    p_init.add_argument(
        "--filter", action="append", default=None, help="Glob pattern for traced exports"
    )
    p_init.add_argument("-o", "--output", default=None, help="Output JSON spec file path")
    p_init.set_defaults(func=_cmd_init_spec)

    p_verify = sub.add_parser("verify", help="Run 3-Gate Export Fidelity & Loop-Safety Oracle")
    p_verify.add_argument("target", help="Path to ShimSpec JSON or PE DLL")
    p_verify.set_defaults(func=_cmd_verify)

    p_gen = sub.add_parser("generate", help="Compile proxy C++20, .def, and CMakeLists.txt")
    p_gen.add_argument("target", help="Path to ShimSpec JSON or PE DLL")
    p_gen.add_argument("--mode", choices=["forward", "trace"], default=None)
    p_gen.add_argument("--upstream", default=None, help="Upstream DLL path or name")
    p_gen.add_argument("--trace-log", default=None, help="Default JSONL trace output path")
    p_gen.add_argument(
        "--filter", action="append", default=None, help="Glob pattern for traced exports"
    )
    p_gen.add_argument("-o", "--output", default=None, help="Output project directory")
    p_gen.set_defaults(func=_cmd_generate)

    p_inspect = sub.add_parser("inspect", help="Render standalone dark-mode HTML5 inspector")
    p_inspect.add_argument("target", help="Path to ShimSpec JSON or PE DLL")
    p_inspect.add_argument("-o", "--output", default=None, help="Output HTML file path")
    p_inspect.set_defaults(func=_cmd_inspect)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (DllShimError, OSError) as exc:
        print(f"dllshim error: {_safe(str(exc))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
