#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/7] cargo fmt --all -- --check"
cargo fmt --all -- --check

echo "==> [2/7] cargo clippy --workspace --all-targets --all-features -- -D warnings"
cargo clippy --workspace --all-targets --all-features -- -D warnings

echo "==> [3/7] cargo test --workspace"
cargo test --workspace

echo "==> [4/7] cargo doc --workspace --no-deps"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

echo "==> [5/7] cargo audit"
if command -v cargo-audit >/dev/null 2>&1; then
  cargo audit
else
  echo "SKIPPED: cargo-audit is not installed"
fi

echo "==> [6/7] Verify zero panics/unwrap/expect/todo/unimplemented in non-test src/"
python3 - <<'PY'
import pathlib
import re
import sys

BANNED = re.compile(r'(\.unwrap\s*\(|\.expect\s*\(|\bpanic!\s*\(|\btodo!\s*\(|\bunimplemented!\s*\()')
CFG_TEST_RE = re.compile(r'#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]')
MOD_DECL_RE = re.compile(r'\b(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;')

def strip_comments_and_strings(text):
    cleaned_lines = []
    in_block_comment = False
    for raw_line in text.splitlines():
        cleaned = []
        i = 0
        n = len(raw_line)
        in_string = False
        while i < n:
            if in_block_comment:
                if raw_line[i:i+2] == "*/":
                    in_block_comment = False
                    i += 2
                else:
                    i += 1
                continue
            if in_string:
                if raw_line[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if raw_line[i] == '"':
                    in_string = False
                i += 1
                continue
            if raw_line[i:i+2] == "//":
                break
            if raw_line[i:i+2] == "/*":
                in_block_comment = True
                i += 2
                continue
            if raw_line[i] == '"':
                in_string = True
                cleaned.append('"')
                i += 1
                continue
            cleaned.append(raw_line[i])
            i += 1
        cleaned_lines.append("".join(cleaned))
    return cleaned_lines

all_rs_files = [
    rs_file
    for rs_file in sorted(pathlib.Path("crates").glob("*/src/**/*.rs"))
    if rs_file.parts[1] != "potemkin-tests"
]

file_lines = {rs_file: strip_comments_and_strings(rs_file.read_text(encoding="utf-8")) for rs_file in all_rs_files}

cfg_test_only_mods = set()
unconditional_mods = set()

for rs_file, lines in file_lines.items():
    mod_dir = rs_file.parent if rs_file.name in ("lib.rs", "main.rs", "mod.rs") else rs_file.parent / rs_file.stem
    in_cfg_test = False
    pending_cfg_test = False
    brace_depth = 0
    for line in lines:
        if not in_cfg_test and CFG_TEST_RE.search(line):
            pending_cfg_test = True

        if not in_cfg_test:
            for m in MOD_DECL_RE.finditer(line):
                mod_name = m.group(1)
                targets = (
                    (mod_dir / f"{mod_name}.rs").resolve(),
                    (mod_dir / mod_name / "mod.rs").resolve(),
                )
                if pending_cfg_test:
                    cfg_test_only_mods.update(targets)
                else:
                    unconditional_mods.update(targets)
            if ";" in line and not line.strip().startswith("#"):
                pending_cfg_test = False

        if pending_cfg_test:
            opens = line.count("{")
            closes = line.count("}")
            if opens > 0:
                in_cfg_test = True
                pending_cfg_test = False
                brace_depth = opens - closes
                if brace_depth <= 0:
                    in_cfg_test = False
                    brace_depth = 0
            continue

        if in_cfg_test:
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0:
                in_cfg_test = False
                brace_depth = 0

test_only_files = cfg_test_only_mods - unconditional_mods
violations = []

for rs_file, lines in file_lines.items():
    resolved = rs_file.resolve()
    if resolved in test_only_files:
        continue
    # Also skip submodules nested under a strictly #[cfg(test)]-gated `<mod>/mod.rs`.
    if any(t.name == "mod.rs" and t.parent in resolved.parents for t in test_only_files):
        continue

    in_cfg_test = False
    pending_cfg_test = False
    brace_depth = 0

    for lineno, line in enumerate(lines, start=1):
        if not in_cfg_test and CFG_TEST_RE.search(line):
            pending_cfg_test = True

        if pending_cfg_test:
            opens = line.count("{")
            closes = line.count("}")
            if opens > 0:
                in_cfg_test = True
                pending_cfg_test = False
                brace_depth = opens - closes
                if brace_depth <= 0:
                    in_cfg_test = False
                    brace_depth = 0
            elif ";" in line and not line.strip().startswith("#"):
                pending_cfg_test = False
            continue

        if in_cfg_test:
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0:
                in_cfg_test = False
                brace_depth = 0
            continue

        m = BANNED.search(line)
        if m:
            violations.append(f"{rs_file}:{lineno}: banned pattern `{m.group(1).strip()}`")

if violations:
    for v in violations:
        print(f"ERROR: {v}", file=sys.stderr)
    sys.exit(1)

print("OK: zero banned panic/unwrap/expect/todo/unimplemented patterns in non-test src/")
PY

echo "==> [7/7] Verify core crate dependency isolation (no ratatui/crossterm/reqwest)"
CORE_CRATES=(
  potemkin-vfs
  potemkin-net
  potemkin-vault
  potemkin-audio
  potemkin-runtime
  potemkin-packs
  potemkin-harness
  potemkin
)

for crate in "${CORE_CRATES[@]}"; do
  tree_out="$(cargo tree -p "$crate" --all-features --edges normal)"
  if echo "$tree_out" | grep -E '(^|[[:space:]])(ratatui|crossterm|reqwest) v' >/dev/null; then
    echo "ERROR: core crate $crate unexpectedly depends on ratatui/crossterm/reqwest" >&2
    echo "$tree_out" | grep -E '(^|[[:space:]])(ratatui|crossterm|reqwest) v' >&2
    exit 1
  fi
done
echo "OK: all ${#CORE_CRATES[@]} core crates are isolated from ratatui, crossterm, and reqwest"
echo "ALL GATES PASSED"
