#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: install_wheel.sh [OPTIONS] <wheel_or_dir>...

Extracts pure-Python .whl packages into a Potemkin site-packages directory
(for mounting at /home/<user>/.local/lib/python3.14/site-packages) and/or
creates a deterministic ustar .tar overlay for offline wheelhouse mounting.

Options:
  --target <dir>         Host directory for site-packages extraction.
  --home-root <dir>      Host /home root; pairs with --user to target
                         <dir>/<user>/.local/lib/python3.14/site-packages.
  --user <name>          Sandbox username (default: sandbox) when using --home-root.
  --overlay-tar <file>   Write an uncompressed POSIX ustar .tar overlay of the
                         installed site-packages (mountable via PackOverlay).
  --allow-wasm-abi       Allow non-"none-any" wheel tags (still rejects native
                         .so/.pyd/.dll/.dylib files; reserved for static WASI metadata).
  --force                Overwrite existing files in --target.
  --dry-run              Validate wheels and list members without writing files.
  -h, --help             Show this help message.

Examples:
  # Install into a host-mounted sandbox user directory:
  ./packs/python/install_wheel.sh --target ./workspace/.local/lib/python3.14/site-packages ./wheels/*.whl

  # Build an offline read-only wheelhouse overlay .tar:
  ./packs/python/install_wheel.sh --overlay-tar ./wheelhouse.tar ./wheels/
EOF
}

TARGET_DIR=""
HOME_ROOT=""
SANDBOX_USER="sandbox"
OVERLAY_TAR=""
ALLOW_WASM_ABI=0
FORCE=0
DRY_RUN=0
INPUTS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      TARGET_DIR="${2:-}"
      shift 2
      ;;
    --home-root)
      HOME_ROOT="${2:-}"
      shift 2
      ;;
    --user)
      SANDBOX_USER="${2:-}"
      shift 2
      ;;
    --overlay-tar)
      OVERLAY_TAR="${2:-}"
      shift 2
      ;;
    --allow-wasm-abi)
      ALLOW_WASM_ABI=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      INPUTS+=("$1")
      shift
      ;;
  esac
done

if [[ ${#INPUTS[@]} -eq 0 ]]; then
  echo "ERROR: At least one .whl file or wheelhouse directory is required." >&2
  usage >&2
  exit 2
fi

if [[ -z "${TARGET_DIR}" ]] && [[ -n "${HOME_ROOT}" ]]; then
  TARGET_DIR="${HOME_ROOT}/${SANDBOX_USER}/.local/lib/python3.14/site-packages"
fi

if [[ -z "${TARGET_DIR}" ]] && [[ -z "${OVERLAY_TAR}" ]] && [[ "${DRY_RUN}" -eq 0 ]]; then
  echo "ERROR: Specify --target, --home-root, --overlay-tar, or --dry-run." >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: host python3 is required to inspect/extract .whl archives." >&2
  exit 1
fi

python3 - "${TARGET_DIR}" "${OVERLAY_TAR}" "${ALLOW_WASM_ABI}" "${FORCE}" "${DRY_RUN}" "${INPUTS[@]}" <<'PYEOF'
import io
import os
import pathlib
import posixpath
import shutil
import sys
import tarfile
import tempfile
import zipfile

target_arg = sys.argv[1]
overlay_tar_arg = sys.argv[2]
allow_wasm_abi = sys.argv[3] == "1"
force = sys.argv[4] == "1"
dry_run = sys.argv[5] == "1"
raw_inputs = sys.argv[6:]

NATIVE_SUFFIXES = (".so", ".pyd", ".dll", ".dylib", ".exe", ".sl")

wheels: list[pathlib.Path] = []
for raw in raw_inputs:
    p = pathlib.Path(raw)
    if p.is_dir():
        found = sorted(p.glob("*.whl"))
        if not found:
            raise SystemExit(f"ERROR: No .whl files found in directory: {p}")
        wheels.extend(found)
    elif p.is_file():
        if p.suffix != ".whl":
            raise SystemExit(f"ERROR: Expected .whl archive, got: {p}")
        wheels.append(p)
    else:
        raise SystemExit(f"ERROR: Input path does not exist: {p}")


def sanitize_rel_path(member: str) -> str:
    if "\0" in member or "\\" in member or member.startswith("/"):
        raise SystemExit(f"ERROR: Unsafe path in wheel: {member!r}")
    if len(member) >= 2 and member[0].isalpha() and member[1] == ":":
        raise SystemExit(f"ERROR: Windows drive prefix in wheel path: {member!r}")
    parts = [seg for seg in member.split("/") if seg not in ("", ".")]
    if any(seg == ".." for seg in parts):
        raise SystemExit(f"ERROR: Path traversal '..' in wheel: {member!r}")
    if not parts:
        return ""
    return posixpath.join(*parts)


def validate_wheel(whl_path: pathlib.Path) -> list[tuple[zipfile.ZipInfo, str]]:
    with zipfile.ZipFile(whl_path, "r") as zf:
        names = zf.namelist()
        wheel_meta_files = [n for n in names if n.endswith(".dist-info/WHEEL")]
        if not wheel_meta_files:
            raise SystemExit(f"ERROR: {whl_path.name} missing *.dist-info/WHEEL metadata")

        wheel_meta_text = zf.read(wheel_meta_files[0]).decode("utf-8", errors="replace")
        tags = []
        for line in wheel_meta_text.splitlines():
            if line.lower().startswith("tag:"):
                tags.append(line.split(":", 1)[1].strip())

        if not tags:
            raise SystemExit(f"ERROR: {whl_path.name} has no Tag entries in WHEEL metadata")

        pure_ok = any(tag.endswith("-none-any") for tag in tags)
        if not pure_ok and not allow_wasm_abi:
            raise SystemExit(
                f"ERROR: {whl_path.name} is not a pure-Python wheel (tags={tags}). "
                "Potemkin wasm32-wasip1 cannot dlopen native C extensions; see packs/python/README.md "
                "for static WASI extension roadmap."
            )

        mapped: list[tuple[zipfile.ZipInfo, str]] = []
        for info in zf.infolist():
            if info.is_dir():
                continue
            clean = sanitize_rel_path(info.filename)
            if not clean:
                continue

            lower = clean.lower()
            if lower.endswith(NATIVE_SUFFIXES) or ".so." in lower:
                raise SystemExit(
                    f"ERROR: {whl_path.name} contains native shared/binary artifact {clean!r}, "
                    "which cannot execute in wasm32-wasip1."
                )

            # Map *.data/purelib/<rel> into site-packages root; reject *.data/platlib/
            parts = clean.split("/")
            if len(parts) >= 2 and parts[0].endswith(".data"):
                category = parts[1]
                if category == "platlib":
                    raise SystemExit(
                        f"ERROR: {whl_path.name} contains platlib payload {clean!r}; "
                        "only pure-Python wheels are supported."
                    )
                if category == "purelib":
                    if len(parts) < 3:
                        continue
                    dest_rel = posixpath.join(*parts[2:])
                else:
                    # Keep headers/scripts/data under __potemkin_wheel_data__ or skip scripts?
                    # Preserve under .data/ inside site-packages only if safe; skip nothing silently.
                    dest_rel = clean
            else:
                dest_rel = clean

            if dest_rel == "sitecustomize.py":
                raise SystemExit(
                    f"ERROR: {whl_path.name} attempts to install top-level sitecustomize.py, "
                    "which is reserved by Potemkin's runtime sandbox bridge."
                )

            mapped.append((info, dest_rel))
        return mapped


staged_dir: pathlib.Path | None = None
cleanup_temp = False

if dry_run:
    for whl in wheels:
        entries = validate_wheel(whl)
        print(f"[dry-run] Valid pure-Python wheel: {whl.name} ({len(entries)} files)")
    sys.exit(0)

if target_arg:
    staged_dir = pathlib.Path(target_arg)
    staged_dir.mkdir(parents=True, exist_ok=True)
else:
    staged_dir = pathlib.Path(tempfile.mkdtemp(prefix="potemkin-wheelhouse-"))
    cleanup_temp = True

try:
    total_files = 0
    for whl in wheels:
        entries = validate_wheel(whl)
        with zipfile.ZipFile(whl, "r") as zf:
            for info, dest_rel in entries:
                out_path = staged_dir.joinpath(*dest_rel.split("/"))
                if out_path.exists() and not force:
                    raise SystemExit(
                        f"ERROR: Target file already exists: {out_path} (pass --force to overwrite)"
                    )
                out_path.parent.mkdir(parents=True, exist_ok=True)
                data = zf.read(info.filename)
                out_path.write_bytes(data)
                os.chmod(out_path, 0o644)
                total_files += 1
        print(f"[wheel] Installed {whl.name} ({len(entries)} files) -> {staged_dir}")

    if overlay_tar_arg:
        overlay_path = pathlib.Path(overlay_tar_arg)
        overlay_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_tar = overlay_path.with_suffix(".tar.tmp")
        dirs_seen: set[str] = set()
        tar_entries: list[tuple[str, pathlib.Path | None, bool]] = []

        for root, dirs, files in os.walk(staged_dir):
            root_p = pathlib.Path(root)
            rel_root = root_p.relative_to(staged_dir)
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for d in dirs:
                rel_d = (rel_root / d).as_posix()
                if rel_d not in dirs_seen:
                    dirs_seen.add(rel_d)
                    tar_entries.append((rel_d, None, True))
            for fname in sorted(files):
                if fname.endswith((".pyc", ".pyo")):
                    continue
                fpath = root_p / fname
                rel_f = (rel_root / fname).as_posix()
                tar_entries.append((rel_f, fpath, False))

        tar_entries.sort(key=lambda item: item[0])
        with tarfile.open(tmp_tar, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for arcname, src_p, is_dir in tar_entries:
                ti = tarfile.TarInfo(name=arcname)
                ti.mtime = 0
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                if is_dir:
                    ti.type = tarfile.DIRTYPE
                    ti.mode = 0o755
                    ti.size = 0
                    tf.addfile(ti)
                else:
                    assert src_p is not None
                    payload = src_p.read_bytes()
                    ti.type = tarfile.REGTYPE
                    ti.mode = 0o644
                    ti.size = len(payload)
                    tf.addfile(ti, io.BytesIO(payload))
        tmp_tar.replace(overlay_path)
        print(f"[wheel] Wrote ustar overlay archive: {overlay_path} ({total_files} files)")
finally:
    if cleanup_temp and staged_dir is not None:
        shutil.rmtree(staged_dir, ignore_errors=True)
PYEOF
