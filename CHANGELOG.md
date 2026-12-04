# Changelog

## 0.2.0 — 2026-12-12

Audit + hardening pass and alias-export support.

### Added

- **Alias exports**: multiple names bound to one ordinal/RVA are preserved
  through parsing, ShimSpec JSON (`aliases`, backward-compatible loading),
  `.def`/C++ codegen, the 3-Gate Oracle, CLI (`aka ...`) and the HTML
  inspector. Previously every name after the first was silently dropped,
  leaving phantom `NONAME` ordinals.
- `SyntheticExport.aliases` for building alias test fixtures.
- `sanitize_display_text` for terminal-safe rendering of untrusted strings.

### Fixed (security / correctness)

- **Terminal-escape injection**: `dllshim exports` printed DLL/export/
  section/forwarder strings raw, so a crafted DLL could inject ANSI/OSC
  sequences into the analyst's terminal. All untrusted strings are now
  escaped in CLI and HTML output (HTML code tabs keep real newlines).
- **`.def` injection surface**: export names, aliases, forwarder targets and
  upstream paths are validated against strict charset allowlists instead of
  a denylist; linker-breaking characters (`#`, `/`, `:`, brackets, C1
  controls, non-ASCII) are rejected loudly. MSVC template-instantiation
  manglings containing `$` (e.g. `??0?$basic_string@...`) now generate
  correctly instead of being rejected.
- **Export-directory size overflow**: a directory range wrapping the 32-bit
  RVA space or extending past `SizeOfImage` misclassified DATA exports as
  forwarders with garbage targets; now rejected.
- **Ghost exports**: a named export pointing at a null `AddressOfFunctions`
  slot silently vanished; now rejected.
- **JSON robustness**: deeply nested ShimSpec JSON (`RecursionError`) and
  huge integers now raise `ShimValidationError`; caps on export count,
  trace-filter count/length, and PE string length (16 KiB).
- Oracle self-forwarding check also splits `Module.Symbol` at the first dot
  (loader semantics), and `synthetic_pe` raises `PeFormatError` instead of
  `UnicodeEncodeError` for non-ASCII strings.

### Performance

- Oracle verification is linear in export count: Gate 1 collects wrapper
  ordinals in one regex pass (was a whole-file substring scan per export)
  and Gate 2 strips C++ comments/literals with a chunk tokenizer (was
  char-by-char Python). Verifying a 20,000-export traced DLL dropped from
  ~100s to ~0.7s; export tables are bulk-unpacked during parsing.

## 0.1.0

- Initial release: PE32+/PE32 export parser, ShimSpec IR, forward/trace
  proxy codegen (`.def`, C++20, CMake), 3-Gate Fidelity Oracle, HTML5
  inspector, synthetic PE builder, CLI.
