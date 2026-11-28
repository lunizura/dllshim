from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Literal

from dllshim.errors import ShimValidationError

MAX_PE_ORDINAL = 0xFFFF
MAX_PE_RVA = 0xFFFFFFFF

_FORBIDDEN_INJECTION_CHARS: frozenset[str] = frozenset(
    {'"', "'", ";", "$", "(", ")", "`", "{", "}", "=", "<", ">"}
)
_SAFE_DLL_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*$")


def extract_pe_basename(value: str) -> str:
    """Extract the final filename component across both Windows ('\\') and POSIX ('/') paths."""
    cleaned = value.strip().replace("\\", "/")
    leaf = cleaned.rsplit("/", 1)[-1]
    if len(leaf) >= 2 and leaf[1] == ":" and leaf[0].isalpha():
        leaf = leaf[2:]
    return leaf


def _has_control_char(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _find_forbidden_char(value: str, forbidden: frozenset[str]) -> str | None:
    for ch in value:
        if ch in forbidden:
            return ch
    return None


def _require_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ShimValidationError(f"{field_name} must be an integer, got {type(value).__name__}")
    return value


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ShimValidationError(f"{field_name} must be a boolean, got {type(value).__name__}")
    return value


def _require_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise ShimValidationError(f"{field_name} must be a string, got {type(value).__name__}")
    return value


def validate_dll_name(dll_name: str) -> None:
    if not isinstance(dll_name, str) or not dll_name:
        raise ShimValidationError("dll_name must be a non-empty string")
    if _has_control_char(dll_name):
        raise ShimValidationError(f"dll_name contains forbidden control characters: {dll_name!r}")
    if any(ch.isspace() for ch in dll_name):
        raise ShimValidationError(f"dll_name must not contain whitespace: {dll_name!r}")
    if "/" in dll_name or "\\" in dll_name or ":" in dll_name:
        raise ShimValidationError(
            f"dll_name must be a bare filename without path separators or drive letters: {dll_name!r}"
        )
    if ".." in dll_name or dll_name.endswith("."):
        raise ShimValidationError(f"dll_name contains invalid dot/traversal syntax: {dll_name!r}")
    if not _SAFE_DLL_NAME_RE.match(dll_name):
        raise ShimValidationError(
            f"dll_name contains forbidden characters for .def/CMake generation: {dll_name!r}"
        )
    stem = dll_name[:-4] if dll_name.lower().endswith(".dll") else dll_name
    if not stem or stem.endswith("."):
        raise ShimValidationError(f"dll_name has an empty or invalid stem: {dll_name!r}")


def normalize_upstream_module(upstream_target: str) -> str:
    """Validate and normalize an upstream DLL target into a PE export forwarder module specifier."""
    if not isinstance(upstream_target, str) or not upstream_target.strip():
        raise ShimValidationError("upstream_target must be non-empty for shim code generation")
    if _has_control_char(upstream_target):
        raise ShimValidationError(
            f"upstream_target contains forbidden control characters: {upstream_target!r}"
        )
    if any(ch.isspace() for ch in upstream_target):
        raise ShimValidationError(
            "upstream_target cannot contain whitespace because MSVC .def export forwarders "
            "reject spaces; use an 8.3 short path, relative module name, or "
            "\\\\.\\GLOBALROOT\\... / \\\\?\\GLOBALROOT\\... path"
        )
    bad = _find_forbidden_char(upstream_target, _FORBIDDEN_INJECTION_CHARS)
    if bad is not None:
        raise ShimValidationError(
            f"upstream_target contains forbidden character {bad!r}: {upstream_target!r}"
        )

    prefix = upstream_target[:-4] if upstream_target.lower().endswith(".dll") else upstream_target
    if not prefix or prefix.endswith(("\\", "/", ":", ".")):
        raise ShimValidationError(
            f"upstream_target {upstream_target!r} normalizes to an empty or invalid forwarder "
            f"module prefix {prefix!r}"
        )
    leaf = extract_pe_basename(prefix)
    if not leaf or leaf in (".", "..") or leaf.endswith("."):
        raise ShimValidationError(
            f"upstream_target {upstream_target!r} has an empty or invalid module filename"
        )
    return prefix


def _validate_symbol_token(value: str, label: str) -> None:
    if _has_control_char(value):
        raise ShimValidationError(f"{label} contains forbidden control characters: {value!r}")
    if any(ch.isspace() for ch in value):
        raise ShimValidationError(f"{label} must not contain whitespace: {value!r}")
    bad = _find_forbidden_char(value, _FORBIDDEN_INJECTION_CHARS)
    if bad is not None:
        raise ShimValidationError(f"{label} contains forbidden character {bad!r}: {value!r}")


class ExportKind(str, Enum):
    CODE = "code"
    DATA = "data"
    FORWARDED = "forwarded"


@dataclass
class ExportSymbol:
    ordinal: int
    name: str | None
    rva: int
    kind: ExportKind
    forward_target: str | None = None
    section_name: str = ""
    trace_enabled: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ordinal": self.ordinal,
            "name": self.name,
            "rva": self.rva,
            "kind": self.kind.value,
            "forward_target": self.forward_target,
            "section_name": self.section_name,
            "trace_enabled": self.trace_enabled,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExportSymbol:
        if not isinstance(data, dict):
            raise ShimValidationError("ExportSymbol entry must be a JSON object")
        try:
            kind_raw = data["kind"]
            if isinstance(kind_raw, ExportKind):
                kind = kind_raw
            elif isinstance(kind_raw, str):
                kind = ExportKind(kind_raw)
            else:
                raise ShimValidationError(f"kind must be a string, got {type(kind_raw).__name__}")
            name_raw = data.get("name")
            name = _require_str(name_raw, "name") if name_raw is not None else None
            fwd_raw = data.get("forward_target")
            forward_target = (
                _require_str(fwd_raw, "forward_target") if fwd_raw is not None else None
            )
            section_name = _require_str(data.get("section_name", ""), "section_name")
            trace_enabled = _require_bool(data.get("trace_enabled", False), "trace_enabled")
            return cls(
                ordinal=_require_int(data["ordinal"], "ordinal"),
                name=name,
                rva=_require_int(data["rva"], "rva"),
                kind=kind,
                forward_target=forward_target,
                section_name=section_name,
                trace_enabled=trace_enabled,
            )
        except ShimValidationError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise ShimValidationError(f"Invalid ExportSymbol entry: {exc}") from exc


@dataclass
class ProxyConfig:
    mode: Literal["forward", "trace"] = "forward"
    upstream_target: str = ""
    trace_log_path: str = "dllshim_trace.jsonl"
    trace_filter: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProxyConfig:
        if not isinstance(data, dict):
            raise ShimValidationError("config must be a JSON object")
        try:
            mode = data.get("mode", "forward")
            if not isinstance(mode, str) or mode not in ("forward", "trace"):
                raise ShimValidationError(f"Invalid proxy mode: {mode!r}")
            raw_filter = data.get("trace_filter", [])
            if not isinstance(raw_filter, list):
                raise ShimValidationError("trace_filter must be a list of strings")
            trace_filter = [_require_str(item, "trace_filter[]") for item in raw_filter]
            upstream_target = _require_str(data.get("upstream_target", ""), "upstream_target")
            trace_log_path = _require_str(
                data.get("trace_log_path", "dllshim_trace.jsonl"), "trace_log_path"
            )
            return cls(
                mode=mode,
                upstream_target=upstream_target,
                trace_log_path=trace_log_path,
                trace_filter=trace_filter,
            )
        except ShimValidationError:
            raise
        except (TypeError, ValueError) as exc:
            raise ShimValidationError(f"Invalid ProxyConfig: {exc}") from exc


@dataclass
class ShimSpec:
    dll_name: str
    arch: Literal["x64", "x86"]
    ordinal_base: int
    image_base: int
    config: ProxyConfig
    exports: list[ExportSymbol]

    def to_dict(self) -> dict[str, Any]:
        return {
            "dll_name": self.dll_name,
            "arch": self.arch,
            "ordinal_base": self.ordinal_base,
            "image_base": self.image_base,
            "config": self.config.to_dict(),
            "exports": [sym.to_dict() for sym in self.exports],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ShimSpec:
        if not isinstance(data, dict):
            raise ShimValidationError("ShimSpec payload must be a JSON object")
        try:
            arch = data["arch"]
            if not isinstance(arch, str) or arch not in ("x64", "x86"):
                raise ShimValidationError(f"Unsupported architecture: {arch!r}")
            raw_exports = data.get("exports", [])
            if not isinstance(raw_exports, list):
                raise ShimValidationError("exports must be a list")
            config_raw = data.get("config", {})
            if not isinstance(config_raw, dict):
                raise ShimValidationError("config must be an object")
            spec = cls(
                dll_name=_require_str(data["dll_name"], "dll_name"),
                arch=arch,
                ordinal_base=_require_int(data["ordinal_base"], "ordinal_base"),
                image_base=_require_int(data["image_base"], "image_base"),
                config=ProxyConfig.from_dict(config_raw),
                exports=[ExportSymbol.from_dict(item) for item in raw_exports],
            )
        except ShimValidationError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise ShimValidationError(f"Invalid ShimSpec payload: {exc}") from exc
        validate_shim_spec(spec)
        return spec

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_json(cls, text: str) -> ShimSpec:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ShimValidationError(f"Malformed ShimSpec JSON: {exc}") from exc
        return cls.from_dict(data)


def validate_shim_spec(spec: ShimSpec) -> None:
    validate_dll_name(spec.dll_name)
    if spec.arch not in ("x64", "x86"):
        raise ShimValidationError(f"Unsupported arch {spec.arch!r}; expected 'x64' or 'x86'")
    if (
        isinstance(spec.ordinal_base, bool)
        or not isinstance(spec.ordinal_base, int)
        or spec.ordinal_base < 1
        or spec.ordinal_base > MAX_PE_ORDINAL
    ):
        raise ShimValidationError(
            f"ordinal_base must be an integer in 1..{MAX_PE_ORDINAL}, got {spec.ordinal_base!r}"
        )
    if (
        isinstance(spec.image_base, bool)
        or not isinstance(spec.image_base, int)
        or spec.image_base < 0
    ):
        raise ShimValidationError(
            f"image_base must be a non-negative integer, got {spec.image_base!r}"
        )
    if spec.config.mode not in ("forward", "trace"):
        raise ShimValidationError(f"Unsupported proxy mode: {spec.config.mode!r}")

    normalize_upstream_module(spec.config.upstream_target)

    if not isinstance(spec.config.trace_log_path, str) or _has_control_char(
        spec.config.trace_log_path
    ):
        raise ShimValidationError(
            f"trace_log_path must be a string without control characters: "
            f"{spec.config.trace_log_path!r}"
        )

    seen_ordinals: set[int] = set()
    seen_names: set[str] = set()
    for sym in spec.exports:
        if isinstance(sym.ordinal, bool) or not isinstance(sym.ordinal, int):
            raise ShimValidationError(f"Export ordinal must be an integer, got {sym.ordinal!r}")
        if sym.ordinal < spec.ordinal_base:
            raise ShimValidationError(
                f"Export ordinal {sym.ordinal} is less than ordinal_base {spec.ordinal_base}"
            )
        if sym.ordinal > MAX_PE_ORDINAL:
            raise ShimValidationError(
                f"Export ordinal {sym.ordinal} exceeds 16-bit PE maximum ({MAX_PE_ORDINAL})"
            )
        if sym.ordinal in seen_ordinals:
            raise ShimValidationError(f"Duplicate export ordinal {sym.ordinal}")
        seen_ordinals.add(sym.ordinal)

        if sym.name is not None:
            if not isinstance(sym.name, str) or not sym.name:
                raise ShimValidationError(
                    f"Export ordinal {sym.ordinal} has empty string name; use None for NONAME"
                )
            _validate_symbol_token(sym.name, f"Export name (ordinal {sym.ordinal})")
            if sym.name in seen_names:
                raise ShimValidationError(f"Duplicate export name {sym.name!r}")
            seen_names.add(sym.name)

        if (
            isinstance(sym.rva, bool)
            or not isinstance(sym.rva, int)
            or sym.rva < 0
            or sym.rva > MAX_PE_RVA
        ):
            raise ShimValidationError(
                f"Export ordinal {sym.ordinal} has invalid RVA {sym.rva!r} (expected 0..0xFFFFFFFF)"
            )

        if sym.kind == ExportKind.FORWARDED:
            if not isinstance(sym.forward_target, str) or not sym.forward_target.strip():
                raise ShimValidationError(
                    f"Forwarded export ordinal {sym.ordinal} requires a non-empty forward_target"
                )
            _validate_symbol_token(sym.forward_target, f"forward_target (ordinal {sym.ordinal})")
            if "." not in sym.forward_target:
                raise ShimValidationError(
                    f"Forwarded export ordinal {sym.ordinal} forward_target must have "
                    f"'Module.Symbol' or 'Module.#Ordinal' syntax: {sym.forward_target!r}"
                )
            fwd_mod, fwd_sym = sym.forward_target.rsplit(".", 1)
            if not fwd_mod or fwd_mod.endswith(("\\", "/", ":", ".")) or not fwd_sym:
                raise ShimValidationError(
                    f"Forwarded export ordinal {sym.ordinal} has malformed forward_target: "
                    f"{sym.forward_target!r}"
                )
        elif sym.forward_target is not None:
            if not isinstance(sym.forward_target, str):
                raise ShimValidationError(
                    f"Export ordinal {sym.ordinal} forward_target must be str or None"
                )
            if sym.forward_target:
                _validate_symbol_token(
                    sym.forward_target, f"forward_target (ordinal {sym.ordinal})"
                )

        if not isinstance(sym.trace_enabled, bool):
            raise ShimValidationError(
                f"Export ordinal {sym.ordinal} trace_enabled must be a boolean"
            )
        if sym.trace_enabled and sym.kind != ExportKind.CODE:
            raise ShimValidationError(
                f"Cannot enable tracing on non-CODE export {sym.name or f'#{sym.ordinal}'} "
                f"(kind={sym.kind.value})"
            )
